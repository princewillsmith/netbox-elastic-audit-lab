NETBOX_URL ?= http://localhost:8000
NETBOX_TOKEN ?= nbt_labkey000001.0123456789abcdef0123456789abcdef01234567
ES_URL ?= http://localhost:9200
export NETBOX_URL NETBOX_TOKEN ES_URL

.PHONY: test up seed audit ps kibana down

test:            ## unit + integration tests (no Docker needed)
	python3 -m unittest -v

up:              ## start NetBox, Elasticsearch, Kibana
	docker compose up -d

seed:            ## load seed/intent.json into NetBox
	python3 seed/seed_netbox.py

audit:           ## run the audit and ship findings to Elasticsearch
	python3 -m audit --configs configs --es-url $(ES_URL) --json-out findings.json

ps:              ## PowerShell version of the interface_ip check
	pwsh ./powershell/Test-InterfaceIp.ps1 -NetBoxUrl $(NETBOX_URL) -ConfigDir ./configs

kibana:          ## create the Kibana data view
	python3 elastic/kibana_setup.py

down:
	docker compose down -v
