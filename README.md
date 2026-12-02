# Cloud Attack Detection & Threat Intelligence Platform

This repository contains the SOC dashboard, alert analysis engine, Wazuh detection rules, and PostgreSQL-backed STRIDE threat register for the Cloud Attack Range.

The dashboard uses port 3000. The SOC Compose stack expects an existing Wazuh indexer on the external Docker network `single-node_default`. Configure the indexer and database credentials for your lab and set a random `ANALYST_API_KEY` before starting the stack.

```sh
docker compose -f docker-compose.ai.yml up -d --build
```

Open the Threat Model tab to inspect the seeded threat hypotheses, asset inventory, rule mappings, and observed evidence. Risk estimates require analyst review.
