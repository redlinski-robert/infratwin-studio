"""Official documentation / manual URL catalog for every component type and misconfiguration.

Prioritizes direct official vendor, security/hardening, OWASP, CIS, and NIST documentation URLs.
This registry contains direct links. The manual resolver handles search sources separately.
"""
from __future__ import annotations

import re

# Official documentation URLs per component type_key (covers 100% of built-in & YAML component types)
COMPONENT_MANUALS: dict[str, str] = {
    # Databases
    "postgresql": "https://www.postgresql.org/docs/current/",
    "aws_rds": "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Welcome.html",
    "mysql": "https://dev.mysql.com/doc/refman/8.4/en/",
    "mariadb": "https://mariadb.com/kb/en/documentation/",
    "mssql": "https://learn.microsoft.com/en-us/sql/sql-server/",
    "oracle": "https://docs.oracle.com/en/database/oracle/oracle-database/",
    "mongodb": "https://www.mongodb.com/docs/manual/",
    "neo4j": "https://neo4j.com/docs/operations-manual/current/",
    "clickhouse": "https://clickhouse.com/docs",
    "cassandra": "https://cassandra.apache.org/doc/latest/",
    "cockroachdb": "https://www.cockroachlabs.com/docs/stable/",
    "sqlite": "https://www.sqlite.org/docs.html",
    "timescaledb": "https://docs.timescale.com/",
    "influxdb": "https://docs.influxdata.com/influxdb/",
    "elasticsearch": "https://www.elastic.co/guide/en/elasticsearch/reference/current/index.html",
    "opensearch": "https://opensearch.org/docs/latest/",
    "database_basic": "https://cheatsheetseries.owasp.org/cheatsheets/Database_Security_Cheat_Sheet.html",
    # Cache
    "redis": "https://redis.io/docs/latest/",
    "memcached": "https://docs.memcached.org/",
    "valkey": "https://valkey.io/topics/",
    "varnish": "https://varnish-cache.org/docs/",
    "cache_basic": "https://redis.io/docs/latest/operate/oss_and_stack/management/security/",
    # Messaging
    "rabbitmq": "https://www.rabbitmq.com/docs",
    "kafka": "https://kafka.apache.org/documentation/",
    "nats": "https://docs.nats.io/",
    "activemq": "https://activemq.apache.org/components/artemis/documentation/",
    "mosquitto": "https://mosquitto.org/documentation/",
    "queue_basic": "https://www.rabbitmq.com/docs/production-checklist",
    # Network & Edge
    "nginx": "https://nginx.org/en/docs/",
    "caddy": "https://caddyserver.com/docs/",
    "haproxy": "https://www.haproxy.org/#docs",
    "traefik": "https://doc.traefik.io/traefik/",
    "envoy": "https://www.envoyproxy.io/docs/envoy/latest/",
    "envoy_proxy": "https://www.envoyproxy.io/docs/envoy/latest/",
    "apache_httpd": "https://httpd.apache.org/docs/2.4/",
    "load_balancer": "https://www.haproxy.org/#docs",
    "f5_bigip": "https://techdocs.f5.com/en-us/bigip-17-1-0.html",
    "citrix_netscaler": "https://docs.netscaler.com/en-us/citrix-adc/current-release.html",
    "proxy_basic": "https://nginx.org/en/docs/http/ngx_http_proxy_module.html",
    "waf": "https://coreruleset.org/docs/",
    "waf_basic": "https://owasp.org/www-community/Web_Application_Firewall",
    "cloudflare_waf": "https://developers.cloudflare.com/waf/",
    "firewall": "https://docs.netgate.com/pfsense/en/latest/firewall/index.html",
    "firewall_basic": "https://csrc.nist.gov/pubs/sp/800/41/r1/final",
    "fortigate": "https://docs.fortinet.com/product/fortigate/",
    "paloalto_panos": "https://docs.paloaltonetworks.com/pan-os",
    "pfsense": "https://docs.netgate.com/pfsense/en/latest/",
    "cisco_asa": "https://www.cisco.com/c/en/us/support/security/asa-5500-series-next-generation-firewalls/tsd-products-support-series-home.html",
    "mikrotik_routeros": "https://help.mikrotik.com/docs/",
    "core_switch": "https://www.cisco.com/c/en/us/support/switches/index.html",
    "switch_basic": "https://csrc.nist.gov/pubs/sp/800/41/r1/final",
    "wireguard": "https://www.wireguard.com/quickstart/",
    "openvpn": "https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/",
    "vpn": "https://www.wireguard.com/quickstart/",
    "vpn_basic": "https://csrc.nist.gov/pubs/sp/800/77/r1/final",
    "subnet": "https://datatracker.ietf.org/doc/html/rfc1918",
    "dns_server": "https://bind9.readthedocs.io/en/latest/",
    "bind_dns": "https://bind9.readthedocs.io/en/latest/",
    "cdn": "https://developers.cloudflare.com/cache/",
    "api_gateway": "https://docs.konghq.com/gateway/latest/",
    "kong": "https://docs.konghq.com/gateway/latest/",
    "kong_gateway": "https://docs.konghq.com/gateway/latest/",
    # Identity & IAM
    "keycloak": "https://www.keycloak.org/documentation",
    "active_directory": "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/active-directory-domain-services",
    "okta_entra_id": "https://learn.microsoft.com/en-us/entra/identity/",
    "hashicorp_vault": "https://developer.hashicorp.com/vault/docs",
    "teleport_bastion": "https://goteleport.com/docs/",
    "freeipa": "https://www.freeipa.org/page/Documentation",
    "iam_basic": "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
    # Security & Observability
    "siem": "https://documentation.wazuh.com/current/",
    "siem_basic": "https://csrc.nist.gov/pubs/sp/800/92/final",
    "wazuh": "https://documentation.wazuh.com/current/",
    "splunk": "https://docs.splunk.com/Documentation/Splunk",
    "crowdstrike_edr": "https://www.crowdstrike.com/en-us/cybersecurity-101/endpoint-security/",
    "prometheus": "https://prometheus.io/docs/introduction/overview/",
    "grafana": "https://grafana.com/docs/grafana/latest/",
    "zabbix": "https://www.zabbix.com/documentation/current/en/manual",
    "loki_logging": "https://grafana.com/docs/loki/latest/",
    "jaeger": "https://www.jaegertracing.io/docs/",
    "opentelemetry": "https://opentelemetry.io/docs/",
    # Compute, Platform & OS
    "physical_server": "https://www.cisecurity.org/cis-benchmarks",
    "virtual_machine": "https://www.cisecurity.org/cis-benchmarks",
    "server_basic": "https://www.cisecurity.org/cis-benchmarks",
    "cloud_instance": "https://docs.aws.amazon.com/ec2/",
    "serverless_faas": "https://docs.aws.amazon.com/lambda/latest/dg/welcome.html",
    "proxmox": "https://pve.proxmox.com/pve-docs/",
    "proxmox_lxc": "https://pve.proxmox.com/pve-docs/chapter-pct.html",
    "proxmox_storage": "https://pve.proxmox.com/pve-docs/chapter-pvesm.html",
    "proxmox_network": "https://pve.proxmox.com/pve-docs/chapter-pvesdn.html",
    "vmware_esxi": "https://techdocs.broadcom.com/us/en/vmware-cis/vsphere.html",
    "hyperv": "https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/hyper-v-technology-overview",
    "docker": "https://docs.docker.com/engine/",
    "podman": "https://docs.podman.io/en/latest/",
    "kubernetes": "https://kubernetes.io/docs/home/",
    "managed_k8s": "https://kubernetes.io/docs/concepts/security/",
    "openshift": "https://docs.redhat.com/en/documentation/openshift_container_platform/",
    "ubuntu": "https://ubuntu.com/server/docs",
    "debian": "https://www.debian.org/doc/",
    "almalinux": "https://wiki.almalinux.org/documentation/",
    "rhel": "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/",
    "windows_server": "https://learn.microsoft.com/en-us/windows-server/",
    # Storage & Backup
    "storage": "https://docs.kernel.org/block/index.html",
    "storage_basic": "https://csrc.nist.gov/pubs/sp/800/209/final",
    "object_storage": "https://min.io/docs/minio/linux/index.html",
    "backup_storage": "https://www.cisa.gov/stopransomware/backup-strategies",
    "minio": "https://min.io/docs/minio/linux/index.html",
    "ceph_storage": "https://docs.ceph.com/en/latest/",
    "nfs_nas": "https://linux-nfs.org/wiki/index.php/Main_Page",
    "veeam_backup": "https://helpcenter.veeam.com/docs/backup/vsphere/overview.html",
    # DevOps & CI/CD
    "gitlab": "https://docs.gitlab.com/",
    "jenkins": "https://www.jenkins.io/doc/",
    "argocd": "https://argo-cd.readthedocs.io/en/stable/",
    "harbor": "https://goharbor.io/docs/",
    "sonarqube": "https://docs.sonarsource.com/sonarqube-server/latest/",
    "artifactory": "https://jfrog.com/help/r/jfrog-artifactory-documentation",
    "nexus_artifactory": "https://jfrog.com/help/r/jfrog-artifactory-documentation",
    "sonatype_nexus": "https://help.sonatype.com/en/sonatype-nexus-repository.html",
    "artifactory_repo_local": "https://jfrog.com/help/r/jfrog-artifactory-documentation/local-repositories",
    "artifactory_repo_remote": "https://jfrog.com/help/r/jfrog-artifactory-documentation/remote-repositories",
    "artifactory_repo_virtual": "https://jfrog.com/help/r/jfrog-artifactory-documentation/virtual-repositories",
    # Internal Blueprint Resources
    "rabbitmq_vhost": "https://www.rabbitmq.com/docs/vhosts",
    "rabbitmq_exchange": "https://www.rabbitmq.com/docs/exchanges",
    "rabbitmq_queue": "https://www.rabbitmq.com/docs/queues",
    "rabbitmq_stream": "https://www.rabbitmq.com/docs/streams",
    "rabbitmq_binding": "https://www.rabbitmq.com/docs/tutorials/amqp-concepts",
    "rabbitmq_policy": "https://www.rabbitmq.com/docs/parameters",
    "rabbitmq_permission": "https://www.rabbitmq.com/docs/access-control",
    "pg_database": "https://www.postgresql.org/docs/current/managing-databases.html",
    "pg_schema": "https://www.postgresql.org/docs/current/ddl-schemas.html",
    "pg_table": "https://www.postgresql.org/docs/current/ddl-basics.html",
    "pg_role": "https://www.postgresql.org/docs/current/user-manag.html",
    "k8s_node": "https://kubernetes.io/docs/concepts/architecture/nodes/",
    "k8s_namespace": "https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/",
    "k8s_deployment": "https://kubernetes.io/docs/concepts/workloads/controllers/deployment/",
    "k8s_pod": "https://kubernetes.io/docs/concepts/workloads/pods/",
    "k8s_service": "https://kubernetes.io/docs/concepts/services-networking/service/",
    "k8s_persistent_volume": "https://kubernetes.io/docs/concepts/storage/persistent-volumes/",
    "vmware_workstation": "https://docs.vmware.com/en/VMware-Workstation-Pro/index.html",
    "os_service": "https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html",
    "os_user_group": "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups",
    "os_network_interface": "https://learn.microsoft.com/en-us/windows-server/networking/networking",
    "os_volume_mount": "https://learn.microsoft.com/en-us/windows-server/storage/storage",
    "os_scheduled_task": "https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-start-page",
    "windows_server_role": "https://learn.microsoft.com/en-us/windows-server/administration/server-manager/install-or-uninstall-roles-role-services-or-features",
    "ad_domain": "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/active-directory-domain-services-overview",
    "ad_ou": "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/creating-an-organizational-unit-design",
    "ad_gpo": "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview",
    "ad_user_group": "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups",
    "proxmox_backup": "https://pve.proxmox.com/pve-docs/chapter-vzdump.html",
    "proxmox_snapshot": "https://pve.proxmox.com/pve-docs/chapter-qm.html#qm_snapshots",
    "proxmox_resource_pool": "https://pve.proxmox.com/pve-docs/chapter-pveum.html",
    "esxi_datastore": "https://docs.vmware.com/en/VMware-vSphere/index.html",
    "esxi_vswitch": "https://docs.vmware.com/en/VMware-vSphere/index.html",
    "esxi_port_group": "https://docs.vmware.com/en/VMware-vSphere/index.html",
    "esxi_resource_pool": "https://docs.vmware.com/en/VMware-vSphere/index.html",
    "hyperv_vswitch": "https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/create-a-virtual-switch-for-hyper-v-virtual-machines",
    "hyperv_vhd": "https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/manage/manage-hyper-v-virtual-hard-disks",
    "hyperv_checkpoint": "https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/manage/choose-between-standard-or-production-checkpoints-in-hyper-v",
    "docker_container": "https://docs.docker.com/engine/containers/",
    "docker_network": "https://docs.docker.com/engine/network/",
    "docker_volume": "https://docs.docker.com/engine/storage/volumes/",
    "docker_image": "https://docs.docker.com/get-started/docker-concepts/the-basics/what-is-an-image/",
    "docker_compose_app": "https://docs.docker.com/compose/",
    "github_actions": "https://docs.github.com/en/actions",
    "terraform": "https://developer.hashicorp.com/terraform/docs",
    "ansible": "https://docs.ansible.com/",
    # Applications & Enterprise Apps
    "fastapi": "https://fastapi.tiangolo.com/",
    "react": "https://react.dev/learn",
    "nextjs": "https://nextjs.org/docs",
    "backend": "https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html",
    "app_basic": "https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html",
    "frontend": "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
    "worker": "https://docs.celeryq.dev/en/stable/",
    "microservice": "https://cheatsheetseries.owasp.org/cheatsheets/Microservices_security.html",
    "nodejs": "https://nodejs.org/docs/latest/api/",
    "nodejs_express": "https://expressjs.com/en/advanced/best-practice-security.html",
    "golang_service": "https://go.dev/doc/",
    "php_laravel": "https://laravel.com/docs/security",
    "spring_boot": "https://docs.spring.io/spring-boot/index.html",
    "dotnet_app": "https://learn.microsoft.com/en-us/aspnet/core/",
    "dotnet_api": "https://learn.microsoft.com/en-us/aspnet/core/security/",
    "django": "https://docs.djangoproject.com/en/stable/",
    "django_app": "https://docs.djangoproject.com/en/stable/topics/security/",
    "odoo_erp": "https://www.odoo.com/documentation/18.0/administration.html",
    "magento_shop": "https://experienceleague.adobe.com/en/docs/commerce-operations/configuration-guide/security/security-overview",
    "sap_erp": "https://help.sap.com/docs/",
    "nextcloud": "https://docs.nextcloud.com/",
    "wordpress": "https://developer.wordpress.org/advanced-administration/security/hardening/",
    "exchange_server": "https://learn.microsoft.com/en-us/exchange/",
    "postfix_mail": "https://www.postfix.org/documentation.html",
    "jira_confluence": "https://support.atlassian.com/",
    "workstation_fleet": "https://www.cisecurity.org/cis-benchmarks",
    "iot_scada_plc": "https://csrc.nist.gov/pubs/sp/800/82/r3/final",
    "iot_gateway": "https://csrc.nist.gov/pubs/sp/800/82/r3/final",
    # AI & Analytics
    "vllm_inference": "https://docs.vllm.ai/en/latest/",
    "ollama": "https://github.com/ollama/ollama/tree/main/docs",
    "airflow": "https://airflow.apache.org/docs/",
    "spark": "https://spark.apache.org/docs/latest/",
    "mlflow": "https://mlflow.org/docs/latest/index.html",
    "metabase_bi": "https://www.metabase.com/docs/latest/",
    "qdrant": "https://qdrant.tech/documentation/",
    # Business Processes (standards & regulatory manuals)
    "business_service": "https://www.iso.org/standard/75106.html",
    "bp_ecommerce_sales": "https://docs-prv.pcisecuritystandards.org/",
    "bp_payments_billing": "https://docs-prv.pcisecuritystandards.org/",
    "bp_invoicing_ksef": "https://ksef.podatki.gov.pl/",
    "bp_customer_support": "https://uodo.gov.pl/pl/p/rodo",
    "bp_hr_payroll": "https://uodo.gov.pl/pl/p/rodo",
    "bp_logistics_wms": "https://www.iso.org/standard/75106.html",
    "bp_manufacturing_ot": "https://csrc.nist.gov/pubs/sp/800/82/r3/final",
    "bp_banking_core": "https://eur-lex.europa.eu/eli/reg/2022/2554/oj",
    "bp_healthcare_his": "https://www.enisa.europa.eu/topics/critical-information-infrastructures-and-services/health",
    "bp_b2b_api_portal": "https://owasp.org/API-Security/",
    "bp_bi_reporting": "https://uodo.gov.pl/pl/p/rodo",
    "bp_onboarding_kyc": "https://eur-lex.europa.eu/eli/reg/2022/2554/oj",
}

# Secondary official Security / Hardening / Administration documentation per component type_key
COMPONENT_SECURITY_MANUALS: dict[str, list[str]] = {
    "postgresql": [
        "https://www.postgresql.org/docs/current/client-authentication.html",
        "https://www.postgresql.org/docs/current/ssl-tcp.html",
        "https://www.postgresql.org/docs/current/runtime-config-connection.html",
    ],
    "rabbitmq": [
        "https://www.rabbitmq.com/docs/access-control",
        "https://www.rabbitmq.com/docs/ssl",
        "https://www.rabbitmq.com/docs/production-checklist",
    ],
    "nginx": [
        "https://nginx.org/en/docs/http/configuring_https_servers.html",
        "https://nginx.org/en/docs/http/ngx_http_core_module.html",
    ],
    "kubernetes": [
        "https://kubernetes.io/docs/concepts/security/overview/",
        "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
        "https://kubernetes.io/docs/concepts/services-networking/network-policies/",
    ],
    "docker": [
        "https://docs.docker.com/engine/security/",
        "https://docs.docker.com/engine/security/rootless/",
    ],
    "redis": [
        "https://redis.io/docs/latest/operate/oss_and_stack/management/security/",
        "https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/",
    ],
    "kafka": [
        "https://kafka.apache.org/documentation/#security",
        "https://kafka.apache.org/documentation/#security_authz",
    ],
    "keycloak": [
        "https://www.keycloak.org/server/configuration-production",
        "https://www.keycloak.org/docs/latest/server_admin/",
    ],
    "active_directory": [
        "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory",
    ],
    "fortigate": [
        "https://docs.fortinet.com/document/fortigate/latest/administration-guide/",
        "https://docs.fortinet.com/document/fortigate/latest/best-practices/",
    ],
    "paloalto_panos": [
        "https://docs.paloaltonetworks.com/best-practices",
    ],
    "proxmox": [
        "https://pve.proxmox.com/pve-docs/pve-admin-guide.html",
        "https://pve.proxmox.com/wiki/Firewall",
    ],
    "odoo_erp": [
        "https://www.odoo.com/documentation/18.0/administration/on_premise/deploy.html",
    ],
    "exchange_server": [
        "https://learn.microsoft.com/en-us/exchange/plan-and-deploy/post-installation-tasks/security-best-practices",
    ],
    "veeam_backup": [
        "https://helpcenter.veeam.com/docs/backup/vsphere/hardened_repository.html",
        "https://bp.veeam.com/security/",
    ],
    "fastapi": [
        "https://fastapi.tiangolo.com/tutorial/security/",
    ],
    "artifactory": [
        "https://jfrog.com/help/r/jfrog-platform-administration-documentation/security",
    ],
    "hashicorp_vault": [
        "https://developer.hashicorp.com/vault/tutorials/operations/production-hardening",
    ],
    "wazuh": [
        "https://documentation.wazuh.com/current/user-manual/manager/index.html",
    ],
    "mysql": [
        "https://dev.mysql.com/doc/refman/8.4/en/security.html",
    ],
    "mongodb": [
        "https://www.mongodb.com/docs/manual/administration/security-checklist/",
    ],
    "elasticsearch": [
        "https://www.elastic.co/guide/en/elasticsearch/reference/current/secure-cluster.html",
    ],
    "gitlab": [
        "https://docs.gitlab.com/ee/security/hardening.html",
    ],
    "ubuntu": [
        "https://ubuntu.com/security/certifications/docs/usg",
    ],
    "windows_server": [
        "https://learn.microsoft.com/en-us/windows-server/security/windows-server-security",
    ],
}

CATEGORY_MANUAL_FALLBACKS: dict[str, str] = {
    "Database": "https://cheatsheetseries.owasp.org/cheatsheets/Database_Security_Cheat_Sheet.html",
    "Cache": "https://redis.io/docs/latest/operate/oss_and_stack/management/security/",
    "Messaging": "https://www.rabbitmq.com/docs/production-checklist",
    "Network": "https://nginx.org/en/docs/",
    "Security": "https://www.cisecurity.org/controls",
    "Identity & IAM": "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
    "Compute": "https://www.cisecurity.org/cis-benchmarks",
    "Operating system": "https://www.cisecurity.org/cis-benchmarks",
    "Platform": "https://kubernetes.io/docs/concepts/security/",
    "Storage": "https://csrc.nist.gov/pubs/sp/800/209/final",
    "Observability": "https://opentelemetry.io/docs/",
    "DevOps & CI/CD": "https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html",
    "Application": "https://cheatsheetseries.owasp.org/index.html",
    "Enterprise Apps": "https://www.cisecurity.org/controls",
    "AI & Analytics": "https://genai.owasp.org/",
    "Endpoints & OT": "https://csrc.nist.gov/pubs/sp/800/82/r3/final",
    "Business": "https://www.iso.org/standard/75106.html",
    "Basic": "https://www.cisecurity.org/controls",
    "Blueprint Resource": "https://kubernetes.io/docs/concepts/security/",
}

# Deep-link manuals for specific documented misconfiguration codes
MISCONFIG_MANUALS: dict[str, str] = {
    # RabbitMQ
    "RMQ_GUEST_DEFAULT": "https://www.rabbitmq.com/docs/access-control#default-state",
    "RMQ_LOOPBACK_USERS_DISABLED": "https://www.rabbitmq.com/docs/access-control#loopback-users",
    "RMQ_WEAK_ERLANG_COOKIE": "https://www.rabbitmq.com/docs/clustering#erlang-cookie",
    "RMQ_MGMT_EXPOSED_NO_TLS": "https://www.rabbitmq.com/docs/management#https",
    "RMQ_WILDCARD_VHOST_PERMS": "https://www.rabbitmq.com/docs/access-control#authorisation",
    "RMQ_CLASSIC_NO_QUORUM_DLX": "https://www.rabbitmq.com/docs/quorum-queues",
    # Kafka
    "KAFKA_PLAINTEXT_NO_SASL": "https://kafka.apache.org/documentation/#security",
    "KAFKA_ALLOW_EVERYONE_ACL": "https://kafka.apache.org/documentation/#security_authz",
    "KAFKA_AUTO_CREATE_TOPICS": "https://kafka.apache.org/documentation/#brokerconfigs_auto.create.topics.enable",
    # PostgreSQL
    "PG_HBA_TRUST_OR_MD5": "https://www.postgresql.org/docs/current/auth-pg-hba-conf.html",
    "PG_LISTEN_ALL_NO_SSL": "https://www.postgresql.org/docs/current/ssl-tcp.html",
    "PG_SUPERUSER_APP_ROLE": "https://www.postgresql.org/docs/current/user-manag.html",
    "PG_APP_AS_SUPERUSER": "https://www.postgresql.org/docs/current/user-manag.html",
    "PG_PUBLIC_SCHEMA_CREATE": "https://www.postgresql.org/docs/current/ddl-schemas.html#DDL-SCHEMAS-PATTERNS",
    # MySQL / MariaDB
    "MYSQL_ROOT_REMOTE_OR_EMPTY": "https://dev.mysql.com/doc/refman/8.4/en/default-privileges.html",
    "MYSQL_LOCAL_INFILE_ENABLED": "https://dev.mysql.com/doc/refman/8.4/en/security-against-attack.html",
    "MYSQL_NO_REQUIRE_SECURE_TRANSPORT": "https://dev.mysql.com/doc/refman/8.4/en/using-encrypted-connections.html",
    # Redis
    "REDIS_NO_AUTH_PROTECTED_OFF": "https://redis.io/docs/latest/operate/oss_and_stack/management/security/",
    "REDIS_DANGEROUS_COMMANDS_ENABLED": "https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/",
    # MongoDB / Elasticsearch
    "MONGO_AUTH_DISABLED": "https://www.mongodb.com/docs/manual/administration/security-checklist/",
    "ES_SECURITY_DISABLED": "https://www.elastic.co/guide/en/elasticsearch/reference/current/security-minimal-setup.html",
    # Nginx / Proxy / WAF
    "NGINX_SERVER_TOKENS_ON": "https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens",
    "NGINX_WEAK_TLS_PROTOCOLS": "https://nginx.org/en/docs/http/configuring_https_servers.html",
    "NGINX_NO_RATE_LIMIT": "https://nginx.org/en/docs/http/ngx_http_limit_req_module.html",
    "NGINX_AUTOINDEX_OR_ALIAS_TRAVERSAL": "https://nginx.org/en/docs/http/ngx_http_core_module.html#alias",
    # Kubernetes / Docker
    "K8S_PRIVILEGED_PODS": "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
    "K8S_CLUSTER_ADMIN_WILDCARD": "https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
    "K8S_NO_NETWORK_POLICIES": "https://kubernetes.io/docs/concepts/services-networking/network-policies/",
    "K8S_ETCD_UNENCRYPTED": "https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/",
    "DOCKER_SOCK_EXPOSED": "https://docs.docker.com/engine/security/protect-access/",
    "DOCKER_ROOT_CONTAINERS": "https://docs.docker.com/engine/security/rootless/",
    # Active Directory / Keycloak / Vault
    "AD_KERBEROASTING_RC4": "https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview",
    "AD_LDAP_SIGNING_DISABLED": "https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server",
    "AD_SMBV1_OR_NTLMV1": "https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3",
    "KC_ADMIN_CONSOLE_PUBLIC": "https://www.keycloak.org/server/reverseproxy",
    "KC_NO_MFA_BRUTEFORCE_OFF": "https://www.keycloak.org/docs/latest/server_admin/#_brute_force",
    "VAULT_ROOT_TOKEN_IN_APPS": "https://developer.hashicorp.com/vault/docs/concepts/tokens",
    # Storage / Backup / Firewall / Universal
    "S3_PUBLIC_BUCKET_OR_NO_WORM": "https://min.io/docs/minio/linux/administration/object-management/object-retention.html",
    "VEEAM_NO_IMMUTABLE_REPO": "https://helpcenter.veeam.com/docs/backup/vsphere/hardened_repository.html",
    "FW_MGMT_ON_WAN": "https://docs.fortinet.com/document/fortigate/latest/administration-guide/",
    "FW_ANY_ANY_RULE": "https://csrc.nist.gov/pubs/sp/800/41/r1/final",
    "GEN_DEFAULT_VENDOR_CREDS": "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
    "GEN_NO_CENTRAL_LOGGING": "https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html",
}


def get_component_manual_url(type_key: str, category: str | None = None, version: str | None = None) -> str:
    """Return the official manual URL for any component type_key (with optional version awareness)."""
    if type_key == "postgresql" and version:
        m = re.match(r"^(\d+)", str(version).strip())
        if m and int(m.group(1)) >= 12:
            return f"https://www.postgresql.org/docs/{m.group(1)}/"
    if type_key == "odoo_erp" and version:
        m = re.match(r"^(\d+\.\d+)", str(version).strip())
        if m:
            return f"https://www.odoo.com/documentation/{m.group(1)}/administration.html"
    if type_key in COMPONENT_MANUALS:
        return COMPONENT_MANUALS[type_key]
    if category and category in CATEGORY_MANUAL_FALLBACKS:
        return CATEGORY_MANUAL_FALLBACKS[category]
    return "https://www.cisecurity.org/controls"


def get_misconfig_manual_url(
    code: str,
    type_key: str,
    category: str | None = None,
    source_ref: str | None = None,
) -> str:
    """Return the most specific official manual URL for a documented misconfiguration."""
    if code in MISCONFIG_MANUALS:
        return MISCONFIG_MANUALS[code]
    ref_low = (source_ref or "").lower()
    if "owasp api" in ref_low:
        return "https://owasp.org/API-Security/"
    if "owasp llm" in ref_low or "genai" in ref_low:
        return "https://genai.owasp.org/"
    if "owasp" in ref_low:
        return "https://cheatsheetseries.owasp.org/index.html"
    if "cis " in ref_low or "cis benchmark" in ref_low:
        return "https://www.cisecurity.org/cis-benchmarks"
    if "nist" in ref_low:
        return "https://csrc.nist.gov/publications/sp800"
    return get_component_manual_url(type_key, category)


def get_candidate_manual_urls(
    target_kind: str,
    type_key: str,
    category: str | None = None,
    version: str | None = None,
    misconfig_code: str | None = None,
    source_ref: str | None = None,
) -> list[tuple[str, str]]:
    """Return an ordered, deduplicated list of (url, Polish description) of direct official documentation pages.

    Never returns search engine URLs. Ordered from most specific to broader authoritative documentation.
    """
    candidates: list[tuple[str, str]] = []
    seen: set[str] = set()

    def push(url: str | None, desc: str) -> None:
        if not url:
            return
        norm = url.strip().rstrip("/")
        if not norm or norm in seen:
            return
        seen.add(norm)
        candidates.append((url.strip(), desc))

    if target_kind == "misconfig":
        if misconfig_code and misconfig_code in MISCONFIG_MANUALS:
            push(MISCONFIG_MANUALS[misconfig_code], f"oficjalna dokumentacja dla reguły {misconfig_code}")
        for sec_url in COMPONENT_SECURITY_MANUALS.get(type_key, []):
            push(sec_url, f"oficjalny przewodnik bezpieczeństwa / hardeningu dla {type_key}")
        push(get_component_manual_url(type_key, category, version), f"główna dokumentacja komponentu {type_key}")
        push(get_misconfig_manual_url(misconfig_code or "", type_key, category, source_ref), "dokumentacja standardu / źródła referencyjnego")
    else:
        push(get_component_manual_url(type_key, category, version), f"oficjalna dokumentacja wersji dla {type_key}")
        if type_key in COMPONENT_MANUALS:
            push(COMPONENT_MANUALS[type_key], f"główny portal dokumentacji {type_key}")
        for sec_url in COMPONENT_SECURITY_MANUALS.get(type_key, []):
            push(sec_url, f"oficjalny przewodnik bezpieczeństwa / konfiguracji dla {type_key}")

    ref_low = (source_ref or "").lower()
    if "owasp api" in ref_low:
        push("https://owasp.org/API-Security/", "dokumentacja OWASP API Security")
    elif "owasp" in ref_low:
        push("https://cheatsheetseries.owasp.org/index.html", "OWASP Cheat Sheet Series")
    if "cis" in ref_low:
        push("https://www.cisecurity.org/cis-benchmarks", "katalog CIS Benchmarks")
    if "nist" in ref_low:
        push("https://csrc.nist.gov/publications/sp800", "publikacje NIST SP 800")

    if category and category in CATEGORY_MANUAL_FALLBACKS:
        push(CATEGORY_MANUAL_FALLBACKS[category], f"referencyjna dokumentacja bezpieczeństwa dla kategorii {category}")

    return candidates
