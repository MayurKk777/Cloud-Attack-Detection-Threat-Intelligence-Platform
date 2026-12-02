"""STRIDE threat-model API and idempotent PostgreSQL migration.

All seeded values are analyst hypotheses, not observed incidents.  Evidence is
only created from alert records and therefore never implies a successful attack.
"""
from flask import Blueprint, current_app, jsonify, request, Response
from functools import wraps
from datetime import datetime, timezone
import hashlib, json, os, re

bp = Blueprint("threat_model", __name__, url_prefix="/api/threat-model")
STRIDE = {"Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege"}
STATUS = {"Not tested", "Test pending", "Test passed", "Test failed", "Inconclusive"}
MITIGATION = {"Open", "Planned", "Implemented", "Verified", "Risk accepted"}
RULES = {
 "TM-01": ["100121", "100122"], "TM-02": ["100110", "100111", "100170"], "TM-03": ["100110", "100130", "100131"],
 "TM-04": ["100130", "100131", "100133"], "TM-05": ["100151"], "TM-06": ["100140", "100141", "100142"],
 "TM-07": ["100133"], "TM-08": ["100132"], "TM-11": [], "TM-12": ["100150"], "TM-16": ["100121", "100122"], "TM-17": []}
RULE_META = {"100110": ("CRITICAL: SSRF attack targeting AWS IMDS", 15), "100111": ("WARNING: SSRF attempt via verify-gateway", 8),
 "100121": ("SecureBank: Failed login attempt", 6), "100122": ("ALERT: Brute force attack: 5+ failed logins", 12),
 "100130": ("HIGH: IAM AssumeRole detected", 12), "100131": ("WARNING: IAM session token generated", 10), "100132": ("HIGH: New IAM access key created", 12), "100133": ("CRITICAL: IAM policy modification", 14), "100140": ("CRITICAL: DynamoDB full table SCAN", 14), "100141": ("WARNING: DynamoDB GetItem", 8), "100142": ("CRITICAL: High-frequency DynamoDB access", 14), "100150": ("S3 object accessed", 6), "100151": ("S3 bucket enumeration", 8), "100170": ("ATTACK CHAIN: SSRF followed by credential theft", 15)}
ASSETS = [("AS-01", "SecureBank API", "Process", "Deliberately vulnerable Node.js banking API", "Cloud Target", "192.168.100.20", "Confidential", 5, "Application"), ("AS-02", "Authentication and session management", "Process", "SecureBank login and sessions", "Cloud Target", "192.168.100.20", "Confidential", 5, "Application"), ("AS-03", "Mock IMDS", "Service", "Lab metadata endpoint", "Cloud Target", "192.168.100.20", "Confidential", 5, "Internal cloud"), ("AS-04", "IAM roles and credentials", "Identity", "LocalStack IAM identities", "Cloud Target", "192.168.100.20", "Restricted", 5, "Internal cloud"), ("AS-05", "DynamoDB customer records", "Data store", "Customer data in LocalStack", "Cloud Target", "192.168.100.20", "Restricted", 5, "Internal cloud"), ("AS-06", "S3 storage", "Data store", "LocalStack object storage", "Cloud Target", "192.168.100.20", "Confidential", 4, "Internal cloud"), ("AS-07", "LocalStack cloud services", "Service", "AWS emulation", "Cloud Target", "192.168.100.20", "Internal", 4, "Internal cloud"), ("AS-08", "CloudTrail-style logs", "Data store", "Audit event stream", "Cloud Target", "192.168.100.20", "Internal", 4, "Telemetry"), ("AS-09", "CloudTrail forwarder", "Process", "Forwards audit telemetry", "Cloud Target", "192.168.100.20", "Internal", 4, "Telemetry"), ("AS-10", "Wazuh agent", "Agent", "Endpoint telemetry agent", "Cloud Target", "192.168.100.20", "Internal", 4, "Telemetry"), ("AS-11", "Wazuh manager and indexer", "Service", "SOC detection infrastructure", "SOC", "192.168.100.10", "Internal", 5, "SOC"), ("AS-12", "AI analysis engine", "Process", "Alert enrichment service", "SOC", "192.168.100.10", "Internal", 4, "SOC"), ("AS-13", "PostgreSQL database", "Data store", "Insights and threat-model data", "SOC", "192.168.100.10", "Restricted", 5, "SOC"), ("AS-14", "Flask dashboard", "Process", "Analyst-facing SOC dashboard", "SOC", "192.168.100.10", "Internal", 4, "SOC"), ("AS-15", "Gemini API", "External entity", "Advisory LLM API", "External", None, "Internal", 3, "External")]
THREATS = [("TM-01", "Weak authentication and credential abuse", ["Spoofing"], "AS-02", 3, 4), ("TM-02", "Server-Side Request Forgery", ["Information Disclosure", "Elevation of Privilege"], "AS-01", 4, 5), ("TM-03", "Metadata credential exposure", ["Information Disclosure"], "AS-03", 4, 5), ("TM-04", "Overprivileged IAM role abuse", ["Elevation of Privilege"], "AS-04", 3, 5), ("TM-05", "Unauthorized cloud resource discovery", ["Information Disclosure"], "AS-07", 3, 3), ("TM-06", "Unauthorized DynamoDB data access and exfiltration", ["Information Disclosure"], "AS-05", 4, 5), ("TM-07", "Unauthorized IAM policy modification", ["Tampering", "Elevation of Privilege"], "AS-04", 3, 5), ("TM-08", "Unauthorized IAM access key creation", ["Spoofing", "Elevation of Privilege"], "AS-04", 3, 5), ("TM-09", "Security log tampering", ["Tampering"], "AS-08", 2, 4), ("TM-10", "Insufficient audit evidence", ["Repudiation"], "AS-08", 3, 4), ("TM-11", "SecureBank API resource exhaustion", ["Denial of Service"], "AS-01", 3, 4), ("TM-12", "Unauthorized S3 object access", ["Information Disclosure"], "AS-06", 3, 4), ("TM-13", "Indirect prompt injection through security logs", ["Tampering"], "AS-12", 3, 4), ("TM-14", "Sensitive information disclosure to external AI services", ["Information Disclosure"], "AS-15", 2, 4), ("TM-15", "AI engine resource exhaustion or service failure", ["Denial of Service"], "AS-12", 3, 3), ("TM-16", "Unauthorized SOC dashboard access", ["Spoofing", "Information Disclosure"], "AS-14", 2, 4), ("TM-17", "Unauthorized PostgreSQL modification", ["Tampering"], "AS-13", 2, 5)]

def risk(likelihood, impact):
    value = int(likelihood) * int(impact)
    return value, "Low" if value <= 5 else "Medium" if value <= 11 else "High" if value <= 19 else "Critical"
def db(): return current_app.config["GET_DB"]()
def rows(cur): return [dict(x) for x in cur.fetchall()]
def api_error(message, code=400): return jsonify(success=False, error=message), code
def mutation(f):
    @wraps(f)
    def wrapped(*a, **kw):
        key = os.getenv("ANALYST_API_KEY", "")
        if not key or request.headers.get("X-Analyst-Key") != key: return api_error("Analyst authorization required", 401)
        return f(*a, **kw)
    return wrapped
def clean(value, maximum=4000): return "".join(c for c in str(value) if c >= " " or c in "\n\t")[:maximum]

def init_schema():
    conn=db(); cur=conn.cursor()
    cur.execute("""CREATE EXTENSION IF NOT EXISTS pgcrypto;
    CREATE TABLE IF NOT EXISTS threat_schema_migrations(version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ DEFAULT now());
    CREATE TABLE IF NOT EXISTS threat_assets(asset_id TEXT PRIMARY KEY, name TEXT NOT NULL, asset_type TEXT NOT NULL, description TEXT, hosting_vm TEXT, ip_address INET, data_classification TEXT, business_criticality SMALLINT CHECK(business_criticality BETWEEN 1 AND 5), trust_zone TEXT, security_requirements TEXT, archived BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ DEFAULT now(), updated_at TIMESTAMPTZ DEFAULT now());
    CREATE TABLE IF NOT EXISTS threat_models(threat_id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT, stride_categories JSONB NOT NULL, affected_asset_id TEXT REFERENCES threat_assets(asset_id), threat_actor TEXT, attack_surface TEXT, preconditions TEXT, potential_impact TEXT, likelihood SMALLINT NOT NULL CHECK(likelihood BETWEEN 1 AND 5), impact SMALLINT NOT NULL CHECK(impact BETWEEN 1 AND 5), risk_score SMALLINT NOT NULL, risk_severity TEXT NOT NULL, mitre_techniques JSONB NOT NULL DEFAULT '[]', existing_controls TEXT, recommended_controls TEXT, detection_status TEXT NOT NULL DEFAULT 'No detection rule', validation_status TEXT NOT NULL DEFAULT 'Not tested', mitigation_status TEXT NOT NULL DEFAULT 'Open', residual_likelihood SMALLINT CHECK(residual_likelihood BETWEEN 1 AND 5), residual_impact SMALLINT CHECK(residual_impact BETWEEN 1 AND 5), created_at TIMESTAMPTZ DEFAULT now(), updated_at TIMESTAMPTZ DEFAULT now());
    CREATE TABLE IF NOT EXISTS threat_asset_mappings(threat_id TEXT REFERENCES threat_models(threat_id) ON DELETE CASCADE, asset_id TEXT REFERENCES threat_assets(asset_id), PRIMARY KEY(threat_id,asset_id));
    CREATE TABLE IF NOT EXISTS threat_rule_mappings(threat_id TEXT REFERENCES threat_models(threat_id) ON DELETE CASCADE, rule_id TEXT, rule_description TEXT, rule_level INTEGER, mitre_technique TEXT, rationale TEXT, evidence_type TEXT DEFAULT 'suspicious activity', confidence TEXT DEFAULT 'verified configuration', last_validated_at TIMESTAMPTZ, PRIMARY KEY(threat_id,rule_id));
    CREATE TABLE IF NOT EXISTS threat_detection_evidence(id BIGSERIAL PRIMARY KEY, threat_id TEXT REFERENCES threat_models(threat_id), alert_id TEXT NOT NULL, rule_id TEXT NOT NULL, event_timestamp TIMESTAMPTZ, source_identity TEXT, evidence JSONB, created_at TIMESTAMPTZ DEFAULT now(), UNIQUE(threat_id,alert_id));
    CREATE TABLE IF NOT EXISTS threat_risk_assessments(id BIGSERIAL PRIMARY KEY, threat_id TEXT REFERENCES threat_models(threat_id), likelihood SMALLINT CHECK(likelihood BETWEEN 1 AND 5), impact SMALLINT CHECK(impact BETWEEN 1 AND 5), risk_score SMALLINT, risk_severity TEXT, assessment_type TEXT NOT NULL DEFAULT 'inherent', rationale TEXT, assessed_by TEXT, created_at TIMESTAMPTZ DEFAULT now());
    CREATE TABLE IF NOT EXISTS threat_mitigations(id BIGSERIAL PRIMARY KEY, threat_id TEXT REFERENCES threat_models(threat_id), status TEXT, description TEXT, verified_at TIMESTAMPTZ, created_at TIMESTAMPTZ DEFAULT now());
    CREATE TABLE IF NOT EXISTS threat_validation_runs(run_id UUID PRIMARY KEY DEFAULT gen_random_uuid(), test_name TEXT NOT NULL, threat_ids JSONB NOT NULL, expected_rule_ids JSONB NOT NULL, started_at TIMESTAMPTZ NOT NULL, ended_at TIMESTAMPTZ, expected_outcome TEXT, result TEXT NOT NULL DEFAULT 'Inconclusive', analyst_notes TEXT, created_at TIMESTAMPTZ DEFAULT now());
    CREATE TABLE IF NOT EXISTS threat_validation_results(id BIGSERIAL PRIMARY KEY, run_id UUID REFERENCES threat_validation_runs(run_id) ON DELETE CASCADE, threat_id TEXT REFERENCES threat_models(threat_id), expected_rule_ids JSONB, observed_alert_ids JSONB NOT NULL DEFAULT '[]', detection_latency_seconds NUMERIC, result TEXT NOT NULL DEFAULT 'Inconclusive', UNIQUE(run_id, threat_id));
    CREATE TABLE IF NOT EXISTS threat_ai_recommendations(id BIGSERIAL PRIMARY KEY, threat_id TEXT REFERENCES threat_models(threat_id), provider TEXT NOT NULL, advisory JSONB NOT NULL, created_at TIMESTAMPTZ DEFAULT now());
    CREATE TABLE IF NOT EXISTS threat_audit_logs(id BIGSERIAL PRIMARY KEY, action TEXT, entity_type TEXT, entity_id TEXT, actor TEXT, detail JSONB, created_at TIMESTAMPTZ DEFAULT now());
    CREATE INDEX IF NOT EXISTS idx_evidence_alert ON threat_detection_evidence(alert_id); CREATE INDEX IF NOT EXISTS idx_models_score ON threat_models(risk_score);""")
    for a in ASSETS: cur.execute("INSERT INTO threat_assets(asset_id,name,asset_type,description,hosting_vm,ip_address,data_classification,business_criticality,trust_zone) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(asset_id) DO NOTHING", a)
    for tid,title,cats,asset,l,i in THREATS:
        score,severity=risk(l,i); cur.execute("INSERT INTO threat_models(threat_id,title,description,stride_categories,affected_asset_id,potential_impact,likelihood,impact,risk_score,risk_severity,mitre_techniques) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'[]') ON CONFLICT(threat_id) DO NOTHING",(tid,title,"Initial analyst threat hypothesis; applicability must be validated in the lab.",json.dumps(cats),asset,"See analyst assessment",l,i,score,severity)); cur.execute("INSERT INTO threat_asset_mappings VALUES(%s,%s) ON CONFLICT DO NOTHING",(tid,asset))
        for rid in RULES.get(tid,[]):
            desc,level=RULE_META[rid]; cur.execute("INSERT INTO threat_rule_mappings(threat_id,rule_id,rule_description,rule_level,rationale,last_validated_at) VALUES(%s,%s,%s,%s,%s,now()) ON CONFLICT DO NOTHING",(tid,rid,desc,level,"Verified against cloudtrail_rules.xml"))
        if RULES.get(tid): cur.execute("UPDATE threat_models SET detection_status='Detection rule mapped' WHERE threat_id=%s",(tid,))
    conn.commit(); cur.close(); conn.close()

@bp.get("/assets")
def assets():
    q=request.args.get("q",""); conn=db(); cur=conn.cursor(); cur.execute("SELECT * FROM threat_assets WHERE archived=false AND (name ILIKE %s OR asset_id ILIKE %s) ORDER BY asset_id",(f"%{q}%",f"%{q}%")); data=rows(cur); cur.close();conn.close();return jsonify(success=True,assets=data)
@bp.post("/assets")
@mutation
def add_asset():
    d=request.get_json(silent=True) or {}; required=["asset_id","name","asset_type"]
    if any(not d.get(k) for k in required): return api_error("asset_id, name and asset_type are required")
    conn=db();cur=conn.cursor();
    try: cur.execute("INSERT INTO threat_assets(asset_id,name,asset_type,description,hosting_vm,ip_address,data_classification,business_criticality,trust_zone,security_requirements) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",(clean(d['asset_id'],40),clean(d['name']),clean(d['asset_type'],80),clean(d.get('description','')),clean(d.get('hosting_vm',''),80),d.get('ip_address') or None,clean(d.get('data_classification',''),80),d.get('business_criticality',3),clean(d.get('trust_zone',''),80),clean(d.get('security_requirements',''))));conn.commit()
    except Exception as e: conn.rollback(); return api_error("Asset could not be saved (identifier or input is invalid)",409)
    finally: cur.close();conn.close()
    return jsonify(success=True),201
@bp.route("/assets/<asset_id>",methods=["GET","PUT","DELETE"])
def asset(asset_id):
    if request.method=="GET":
        conn=db();cur=conn.cursor();cur.execute("SELECT * FROM threat_assets WHERE asset_id=%s",(asset_id,));row=cur.fetchone();cur.close();conn.close();return (jsonify(success=True,asset=dict(row)),200) if row else api_error("Asset not found",404)
    key=os.getenv("ANALYST_API_KEY","");
    if not key or request.headers.get("X-Analyst-Key")!=key:return api_error("Analyst authorization required",401)
    conn=db();cur=conn.cursor()
    if request.method=="DELETE": cur.execute("UPDATE threat_assets SET archived=true,updated_at=now() WHERE asset_id=%s",(asset_id,))
    else:
        d=request.get_json(silent=True) or {}; cur.execute("UPDATE threat_assets SET name=COALESCE(%s,name),description=COALESCE(%s,description),business_criticality=COALESCE(%s,business_criticality),trust_zone=COALESCE(%s,trust_zone),updated_at=now() WHERE asset_id=%s",(d.get('name'),d.get('description'),d.get('business_criticality'),d.get('trust_zone'),asset_id))
    found=cur.rowcount;conn.commit();cur.close();conn.close();return (jsonify(success=True),200) if found else api_error("Asset not found",404)

@bp.get("/threats")
def threats():
    q=request.args.get("q",""); severity=request.args.get("severity"); limit=min(max(int(request.args.get("limit",50)),1),200); offset=max(int(request.args.get("offset",0)),0); conn=db();cur=conn.cursor();sql="SELECT t.*,a.name AS asset_name,COALESCE(e.count,0) observed_alert_count FROM threat_models t LEFT JOIN threat_assets a ON a.asset_id=t.affected_asset_id LEFT JOIN (SELECT threat_id,count(*) FROM threat_detection_evidence GROUP BY threat_id)e ON e.threat_id=t.threat_id WHERE (t.title ILIKE %s OR t.threat_id ILIKE %s)"; params=[f"%{q}%",f"%{q}%"]
    if severity: sql+=" AND t.risk_severity=%s";params.append(severity)
    sql+=" ORDER BY t.risk_score DESC,t.threat_id LIMIT %s OFFSET %s";params += [limit,offset];cur.execute(sql,params);data=rows(cur);cur.close();conn.close();return jsonify(success=True,threats=data,limit=limit,offset=offset)
@bp.route("/threats/<threat_id>",methods=["GET","PUT","DELETE"])
def threat(threat_id):
    conn=db();cur=conn.cursor()
    if request.method=="GET": cur.execute("SELECT t.*,a.name asset_name FROM threat_models t LEFT JOIN threat_assets a ON a.asset_id=t.affected_asset_id WHERE t.threat_id=%s",(threat_id,));x=cur.fetchone();cur.close();conn.close();return (jsonify(success=True,threat=dict(x)),200) if x else api_error("Threat not found",404)
    key=os.getenv("ANALYST_API_KEY","");
    if not key or request.headers.get("X-Analyst-Key")!=key:cur.close();conn.close();return api_error("Analyst authorization required",401)
    if request.method=="DELETE":cur.execute("DELETE FROM threat_models WHERE threat_id=%s",(threat_id,))
    else:
        d=request.get_json(silent=True) or {}; cats=d.get("stride_categories")
        if cats and not set(cats).issubset(STRIDE):cur.close();conn.close();return api_error("Invalid STRIDE category")
        if d.get('mitigation_status') and d['mitigation_status'] not in MITIGATION:cur.close();conn.close();return api_error("Invalid mitigation status")
        cur.execute("UPDATE threat_models SET title=COALESCE(%s,title),description=COALESCE(%s,description),stride_categories=COALESCE(%s,stride_categories),mitigation_status=COALESCE(%s,mitigation_status),updated_at=now() WHERE threat_id=%s",(d.get('title'),d.get('description'),json.dumps(cats) if cats else None,d.get('mitigation_status'),threat_id))
    found=cur.rowcount;conn.commit();cur.close();conn.close();return (jsonify(success=True),200) if found else api_error("Threat not found",404)
@bp.post("/threats")
@mutation
def add_threat():
    d=request.get_json(silent=True) or {}; cats=d.get("stride_categories",[])
    if not d.get("threat_id") or not d.get("title") or not cats or not set(cats).issubset(STRIDE): return api_error("threat_id, title and valid stride_categories are required")
    try:l,i=int(d.get('likelihood',3)),int(d.get('impact',3)); assert 1<=l<=5 and 1<=i<=5
    except: return api_error("likelihood and impact must be integers 1-5")
    score,sev=risk(l,i);conn=db();cur=conn.cursor()
    try:cur.execute("INSERT INTO threat_models(threat_id,title,description,stride_categories,affected_asset_id,likelihood,impact,risk_score,risk_severity) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)",(clean(d['threat_id'],40),clean(d['title']),clean(d.get('description','')),json.dumps(cats),d.get('affected_asset_id'),l,i,score,sev));conn.commit()
    except:conn.rollback();return api_error("Threat could not be saved",409)
    finally:cur.close();conn.close()
    return jsonify(success=True,risk_score=score,risk_severity=sev),201
@bp.post("/threats/<threat_id>/risk-assessment")
@mutation
def assess(threat_id):
    d=request.get_json(silent=True) or {}
    try:l,i=int(d['likelihood']),int(d['impact']);assert 1<=l<=5 and 1<=i<=5
    except:return api_error("likelihood and impact must be integers 1-5")
    kind=d.get('assessment_type','inherent');
    if kind not in ('inherent','residual'):return api_error("assessment_type must be inherent or residual")
    score,sev=risk(l,i);conn=db();cur=conn.cursor();cur.execute("INSERT INTO threat_risk_assessments(threat_id,likelihood,impact,risk_score,risk_severity,assessment_type,rationale,assessed_by) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)",(threat_id,l,i,score,sev,kind,clean(d.get('rationale','')),clean(d.get('assessed_by','analyst'),120)));cur.execute("UPDATE threat_models SET " + ("residual_likelihood=%s,residual_impact=%s" if kind=='residual' else "likelihood=%s,impact=%s,risk_score=%s,risk_severity=%s") + ",updated_at=now() WHERE threat_id=%s", (l,i,threat_id) if kind=='residual' else (l,i,score,sev,threat_id));found=cur.rowcount;conn.commit();cur.close();conn.close();return (jsonify(success=True,risk_score=score,risk_severity=sev),200) if found else api_error("Threat not found",404)
@bp.get("/threats/<threat_id>/risk-history")
def risk_history(threat_id):
    conn=db();cur=conn.cursor();cur.execute("SELECT * FROM threat_risk_assessments WHERE threat_id=%s ORDER BY created_at DESC",(threat_id,));d=rows(cur);cur.close();conn.close();return jsonify(success=True,assessments=d)
@bp.get("/threats/<threat_id>/rules")
def threat_rules(threat_id):
    conn=db();cur=conn.cursor();cur.execute("SELECT * FROM threat_rule_mappings WHERE threat_id=%s",(threat_id,));d=rows(cur);cur.close();conn.close();return jsonify(success=True,rules=d)
@bp.get("/threats/<threat_id>/evidence")
def evidence(threat_id):
    conn=db();cur=conn.cursor();cur.execute("SELECT * FROM threat_detection_evidence WHERE threat_id=%s ORDER BY event_timestamp DESC LIMIT 200",(threat_id,));d=rows(cur);cur.close();conn.close();return jsonify(success=True,evidence=d)

@bp.get("/risk-matrix")
def matrix():
    conn=db();cur=conn.cursor();cur.execute("SELECT likelihood,impact,count(*) FROM threat_models GROUP BY likelihood,impact");counts={(x['likelihood'],x['impact']):x['count'] for x in rows(cur)};cur.close();conn.close();return jsonify(success=True,cells=[{"likelihood":l,"impact":i,"risk_score":l*i,"severity":risk(l,i)[1],"count":counts.get((l,i),0)} for l in range(1,6) for i in range(1,6)])
@bp.get("/coverage")
def coverage():
    conn=db();cur=conn.cursor();cur.execute("SELECT count(*) total,count(*) FILTER(WHERE detection_status<>'No detection rule') mapped,count(*) FILTER(WHERE detection_status='Alert observed') observed,count(*) FILTER(WHERE validation_status IN ('Test passed','Test failed','Inconclusive')) completed,count(*) FILTER(WHERE validation_status='Test passed') passed,count(*) FILTER(WHERE validation_status='Test failed') failed FROM threat_models");x=dict(cur.fetchone());cur.close();conn.close();t=x['total'] or 1;return jsonify(success=True,coverage={**x,"detection_rule_coverage_pct":round(100*x['mapped']/t,1),"validation_coverage_pct":round(100*x['completed']/t,1),"validation_pass_rate_pct":round(100*x['passed']/(x['passed']+x['failed']) if x['passed']+x['failed'] else 0,1)})
@bp.get("/stats")
def stats():
    conn=db();cur=conn.cursor();cur.execute("SELECT count(*) total, count(*) FILTER(WHERE risk_severity='Critical') critical,count(*) FILTER(WHERE risk_severity='High') high,count(*) FILTER(WHERE risk_severity='Medium') medium,count(*) FILTER(WHERE risk_severity='Low') low,count(*) FILTER(WHERE detection_status='No detection rule') gaps,count(*) FILTER(WHERE validation_status='Test passed') validated FROM threat_models");x=dict(cur.fetchone());cur.close();conn.close();return jsonify(success=True,stats=x)
@bp.post("/validation/runs")
@mutation
def validation_run():
    d=request.get_json(silent=True) or {}; tids=d.get('threat_ids',[])
    if not d.get('test_name') or not tids:return api_error("test_name and threat_ids are required")
    conn=db();cur=conn.cursor();started=d.get('started_at') or datetime.now(timezone.utc); ended=d.get('ended_at')
    cur.execute("INSERT INTO threat_validation_runs(test_name,threat_ids,expected_rule_ids,started_at,ended_at,expected_outcome,analyst_notes) VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING run_id",(clean(d['test_name'],240),json.dumps(tids),json.dumps(d.get('expected_rule_ids',[])),started,ended,clean(d.get('expected_outcome','')),clean(d.get('analyst_notes',''))));rid=str(cur.fetchone()['run_id'])
    for tid in tids:
        cur.execute("SELECT rule_id FROM threat_rule_mappings WHERE threat_id=%s",(tid,)); expected=[x['rule_id'] for x in cur.fetchall()]
        # Associate only evidence inside a closed test window.  Open runs stay
        # inconclusive until an analyst closes them and re-registers results.
        observed=[]
        if ended:
            cur.execute("SELECT alert_id,event_timestamp FROM threat_detection_evidence WHERE threat_id=%s AND event_timestamp BETWEEN %s AND %s ORDER BY event_timestamp",(tid,started,ended)); observed=rows(cur)
        result="Test passed" if expected and observed else ("Test failed" if expected and ended else "Inconclusive")
        latency=None
        if observed:
            try: latency=(observed[0]['event_timestamp']-datetime.fromisoformat(str(started).replace('Z','+00:00'))).total_seconds()
            except Exception: pass
        cur.execute("INSERT INTO threat_validation_results(run_id,threat_id,expected_rule_ids,observed_alert_ids,detection_latency_seconds,result) VALUES(%s,%s,%s,%s,%s,%s)",(rid,tid,json.dumps(expected),json.dumps([x['alert_id'] for x in observed]),latency,result))
        if result in STATUS: cur.execute("UPDATE threat_models SET validation_status=%s,updated_at=now() WHERE threat_id=%s",(result,tid))
    conn.commit();cur.close();conn.close();return jsonify(success=True,run_id=rid),201
@bp.get("/validation/runs")
def validation_runs():
    conn=db();cur=conn.cursor();cur.execute("SELECT * FROM threat_validation_runs ORDER BY created_at DESC LIMIT 100");d=rows(cur);cur.close();conn.close();return jsonify(success=True,runs=d)
@bp.get("/validation/runs/<run_id>")
def validation_detail(run_id):
    conn=db();cur=conn.cursor();cur.execute("SELECT * FROM threat_validation_runs WHERE run_id=%s",(run_id,));r=cur.fetchone();cur.execute("SELECT * FROM threat_validation_results WHERE run_id=%s",(run_id,));z=rows(cur);cur.close();conn.close();return (jsonify(success=True,run=dict(r),results=z),200) if r else api_error("Run not found",404)

def redact(value): return re.sub(r'(?i)(api[_-]?key|token|password|secret|authorization)\s*[:=]\s*[^\s,]+',r'\1=***',value)
@bp.post("/threats/<threat_id>/analyze")
@mutation
def analyze(threat_id):
    conn=db();cur=conn.cursor();cur.execute("SELECT title,stride_categories,potential_impact,recommended_controls FROM threat_models WHERE threat_id=%s",(threat_id,));t=cur.fetchone()
    if not t:cur.close();conn.close();return api_error("Threat not found",404)
    advisory={"executive_summary":f"{t['title']} is an analyst hypothesis requiring controlled validation.","technical_explanation":"Review mapped telemetry and lab evidence; alerts indicate activity, not confirmed compromise.","recommended_mitigations":["Apply least privilege and validate controls in the isolated lab."],"detection_gaps":["No observed evidence is treated as a coverage gap."],"label":"Advisory fallback — Gemini unavailable or not requested"};cur.execute("INSERT INTO threat_ai_recommendations(threat_id,provider,advisory) VALUES(%s,%s,%s)",(threat_id,"deterministic-fallback",json.dumps(advisory)));conn.commit();cur.close();conn.close();return jsonify(success=True,advisory=advisory)
@bp.get("/report")
@bp.get("/export")
def report():
    conn=db();cur=conn.cursor();cur.execute("SELECT threat_id,title,stride_categories,likelihood,impact,risk_score,risk_severity,detection_status,validation_status,mitigation_status FROM threat_models ORDER BY threat_id");ts=rows(cur);cur.execute("SELECT asset_id,name,asset_type,hosting_vm,trust_zone FROM threat_assets WHERE archived=false ORDER BY asset_id");a=rows(cur);cur.close();conn.close();data={"generated_at":datetime.now(timezone.utc).isoformat(),"scope":"Isolated Cloud Attack Range; initial values are analyst estimates.","assets":a,"threats":ts,"limitations":["LocalStack results do not validate real AWS.","Mapped rules are not proof of exploitation.","Brute-force rule 100122 requires five failures; the supplied script uses two."]}
    if request.args.get("format") != "pdf": return jsonify(success=True,report=data)
    # Dependency-free, text-only PDF for an offline lab deployment. JSON remains
    # the complete machine-readable report; the PDF is its human summary.
    lines=["Cloud Attack Range — STRIDE Security Assessment", "", data["scope"], "", f"Assets: {len(a)} | Threats: {len(ts)}", "", "Threat register:"]
    lines += [f"{t['threat_id']}  {t['risk_severity']} ({t['risk_score']}): {t['title']}" for t in ts]
    lines += ["", "Limitations:"] + data["limitations"]
    escaped=[x.replace("\\","\\\\").replace("(","\\(").replace(")","\\)")[:100] for x in lines]
    content="BT /F1 10 Tf 50 760 Td 14 TL " + " ".join(f"({x}) Tj T*" for x in escaped) + " ET"
    objects=["<< /Type /Catalog /Pages 2 0 R >>","<< /Type /Pages /Kids [3 0 R] /Count 1 >>","<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>","<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",f"<< /Length {len(content.encode())} >>\nstream\n{content}\nendstream"]
    pdf="%PDF-1.4\n"; offsets=[0]
    for n,obj in enumerate(objects,1): offsets.append(len(pdf.encode()));pdf+=f"{n} 0 obj\n{obj}\nendobj\n"
    xref=len(pdf.encode());pdf+=f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n"+"".join(f"{o:010d} 00000 n \n" for o in offsets[1:])+f"trailer << /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF"
    return Response(pdf, mimetype="application/pdf", headers={"Content-Disposition":"attachment; filename=threat-assessment.pdf"})

def correlate_alert(conn, alert):
    """Called by the AI engine for every custom alert, independent of AI threshold."""
    aid=str(alert.get('id') or alert.get('_id') or hashlib.sha256(json.dumps(alert,sort_keys=True).encode()).hexdigest()); rule=str(alert.get('rule',{}).get('id','')); timestamp=alert.get('timestamp') or datetime.now(timezone.utc).isoformat(); source=alert.get('data',{}).get('sourceIPAddress')
    cur=conn.cursor();cur.execute("SELECT threat_id FROM threat_rule_mappings WHERE rule_id=%s",(rule,))
    for row in cur.fetchall(): cur.execute("INSERT INTO threat_detection_evidence(threat_id,alert_id,rule_id,event_timestamp,source_identity,evidence) VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT(threat_id,alert_id) DO NOTHING",(row['threat_id'],aid,rule,timestamp,source,json.dumps(alert)));cur.execute("UPDATE threat_models SET detection_status='Alert observed',updated_at=now() WHERE threat_id=%s",(row['threat_id'],))
    conn.commit();cur.close()
