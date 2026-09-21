# Prowler AWS Findings - Werkplan

Gegenereerd via `prowler-scripts/fetch_all_fail_findings.py` + `generate_werkplan.py`.
Tellingen zijn **na** lokale mutelist-filter (de Prowler-API past de mutelist niet toe).

## Bronnen en scopes

| Account | UID | Laatste completed scan | Ouderdom |
|---|---|---|---|
| inbo-dev | `632683202044` | 2026-09-19 | 2 d |
| inbo-shared-infra | `347082780157` | 2026-07-12 | 71 d **VEROUDERD** |
| inbo-uat | `625469168093` | 2026-09-19 | 2 d |
| inbo-prod | `800040084629` | 2026-09-19 | 2 d |

> **LET OP — niet alle scans zijn vers.** Verouderd (> 7 dagen): inbo-shared-infra (71 dagen). De tellingen voor die account(s) zijn een momentopname van hun laatste completed scan, niet de huidige toestand.

## Totaaloverzicht (actief, na mutelist)

### Actieve findings

| Severity | shared-infra | dev | uat | prod | Totaal |
|---|---|---|---|---|---|
| **CRITICAL** | 0 | 0 | 1 | 2 | **3** |
| **HIGH** | 151 | 19 | 24 | 34 | **228** |
| **MEDIUM** | 522 | 646 | 682 | 963 | **2813** |
| **LOW** | 117 | 299 | 535 | 424 | **1375** |

### Gemute findings (in mutelist.yaml)

| Severity | shared-infra | dev | uat | prod | Totaal |
|---|---|---|---|---|---|
| **CRITICAL** | 3 | 14 | 14 | 12 | **43** |
| **HIGH** | 100 | 228 | 265 | 293 | **886** |
| **MEDIUM** | 2 | 0 | 0 | 0 | **2** |
| **LOW** | 0 | 0 | 0 | 0 | **0** |

## CRITICAL — direct opvolgen (3 actief)

Actieve CRITICAL-findings na mutelist. Hoogste prioriteit: per resource beslissen fixen of (mits verantwoord) muten.

- **uat** — `ecs_task_definitions_no_environment_secrets`
  - resource: `inbo-vbp-solr-efs-1:2`
  - Potential secrets found in ECS task definition inbo-vbp-solr-efs-1 with revision 2: Secrets in container solr-efs -> Generic Username and Password on the environment variable SOLR_ZK_CREDS_AND_ACLS.
- **prod** — `awslambda_function_no_secrets_in_code`
  - resource: `inbo-shop-prod-create-checkout-session`
  - Potential secrets found in Lambda function inbo-shop-prod-create-checkout-session code -> node_modules/@types/node/url.d.ts: URI with Username and Secret on line 425; node_modules/stripe/cjs/crypto/CryptoProvider.js: Generic Secret on line 14, Generic Secret on line 15, Generic Secret on line 28, Generic Secret on line 29; node_modules/stripe/types/crypto/crypto.d.ts: Generic Secret on line 17, Generic Secret on line 18; node_modules/stripe/esm/crypto/CryptoProvider.js: Generic Secret on line 11, Generic Secret on line 12, Generic Secret on line 25, Generic Secret on line 26.
- **prod** — `awslambda_function_no_secrets_in_code`
  - resource: `inbo-shop-prod-stripe-webhook`
  - Potential secrets found in Lambda function inbo-shop-prod-stripe-webhook code -> node_modules/@types/node/url.d.ts: URI with Username and Secret on line 425; node_modules/stripe/cjs/crypto/CryptoProvider.js: Generic Secret on line 14, Generic Secret on line 15, Generic Secret on line 28, Generic Secret on line 29; node_modules/stripe/esm/crypto/CryptoProvider.js: Generic Secret on line 11, Generic Secret on line 12, Generic Secret on line 25, Generic Secret on line 26; node_modules/stripe/types/crypto/crypto.d.ts: Generic Secret on line 17, Generic Secret on line 18.

## HIGH actieplan (228 actieve findings)

Gegroepeerd per aanpak. Per check het aantal actieve HIGH-findings en de aanpak.

### Live-account / CLI-actie (niet via Terraform-code)

- **`ec2_ebs_snapshots_encrypted`** (122) — Bulk re-encrypt (copy-with-encryption + delete oude). Default EBS-encryptie staat al aan in TF.
- **`route53_domains_transferlock_enabled`** (1) — Eenmalige toggle via Route53 Domains.
- **`ec2_ebs_volume_encryption`** (1) — Legacy volumes re-encrypten; default encryptie staat al aan.

### Strategisch / langere doorlooptijd

- **`iam_user_with_temporary_credentials`** (20) — Migratie naar Identity Center/OIDC. Veel zijn service-accounts (SES/ECR) -> per user beslissen of gericht muten.
- **`iam_user_hardware_mfa_enabled`** (20) — Zelfde users als temporary_credentials. Service-accounts kunnen geen hardware-MFA.

### Te reviewen per resource

- **`ecs_task_definitions_containers_readonly_access`** (21) — watina-app al gefixt (v1.2.1, wacht op apply); VBP solr/zk/grafana onder VBP-team; watervogels/riparias = TODO (testen).
- **`vpc_endpoint_connections_trust_boundaries`** (9) — Restrictieve endpoint-policies in inbo-aws-networking-terraform/common-envs/private-link.tf (gedeelde infra).
- **`ec2_networkacl_allow_ingress_any_port`** (8) — Waarschijnlijk default-NACLs van de VPC-module; custom NACL-rules nodig.
- **`iam_role_cross_service_confused_deputy_prevention`** (7) — aws:SourceAccount/aws:SourceArn-condities toevoegen aan service-assumed roles.
- **`secretsmanager_automatic_rotation_enabled`** (5) — RDS-secrets: rotatie instellen of muten. Overige meestal niet rotateerbaar.
- **`iam_role_cross_account_readonlyaccess_policy`** (4) — Cross-account ReadOnlyAccess reviewen per role.
- **`securityhub_enabled`** (2) — 
- **`rds_instance_protected_by_backup_plan`** (2) — Geen Backup=false-tag in TF -> zou gedekt moeten zijn onder opt-out model. Live coverage verifieren; wsl stale.
- **`ec2_securitygroup_allow_ingress_from_internet_to_any_port`** (2) — SG-regels beperken.
- **`ec2_ebs_volume_snapshots_exists`** (2) — Backup plan of accepteren voor stateless volume.
- **`route53_dangling_ip_subdomain_takeover`** (1) — Dangling DNS-record -> verwijderen of herstellen (subdomain takeover-risico).
- **`iam_no_custom_policy_permissive_role_assumption`** (1) — Custom policy laat te brede sts:AssumeRole toe; scopen.

---

## HIGH per check — detail (actieve resources)

### `ec2_ebs_snapshots_encrypted` — 122 (CLI)

- **shared-infra** (122): snap-0009b0d5494fc69fc, snap-001535c3b0a001909, snap-00174b38b8d971c67, snap-007ed2f6d9683664b, snap-00934af03e517f19b, snap-009a6d30e0f3c92a8, snap-00a3faecae7b9bc9b, snap-00c26e7860291ee94, snap-00e94466cd4062c75, snap-00ee8dfb140160a17, snap-0111f8c47d5eab8c9, snap-013d2d495bc3b7c02, snap-014a03e847a4bc167, snap-0160e5a431cd8387d, snap-016162e4f5e463c89, snap-01821b7e41b79c2ca, snap-018dcd806e969ec67, snap-019ba279d09c16543, snap-0200956b2661e512d, snap-0230a90f20fac8066, snap-023f5633651132a8b, snap-026d2612eb18db84f, snap-027892560f4768788, snap-02e5f5786bef12c71, snap-030fa39cd5bae361c, ... +97 meer

### `ecs_task_definitions_containers_readonly_access` — 21 (REVIEW)

- **dev** (4): inbo-vbp-grafana:5, inbo-vbp-solr-efs-1:16, inbo-vbp-zk-solr-efs-1:15, inbo-watina-app:17
- **uat** (7): inbo-vbp-solr-efs-1:2, inbo-vbp-zk-solr-efs-1:2, inbo-watervogels-app:4, riparias-django:7, riparias-rqworker:7, riparias-task:7, riparias-valkey:1
- **prod** (10): inbo-vbp-solr-efs-1:6, inbo-vbp-solr-efs-2:6, inbo-vbp-solr-efs-3:6, inbo-vbp-zk-solr-efs-1:5, inbo-vbp-zk-solr-efs-2:5, inbo-vbp-zk-solr-efs-3:5, riparias-django:2, riparias-rqworker:2, riparias-task:3, riparias-valkey:1

### `iam_user_with_temporary_credentials` — 20 (STRATEGISCH)

- **shared-infra** (6): inbo-aloft-ecr-deployment, inbo-appsheet-s3, inbo-n2kmonitoring-shared-infra-s3-default, inbo-pure-sync-elsevier-user, joris-bongers, otobo-ses-smtp
- **dev** (3): inbo-vbp-biocache-service-email, inbo-vbp-image-service, inbo-vbp-keycloak-email
- **uat** (4): inbo-vbp-biocache-service-email, inbo-vbp-image-service, inbo-vbp-keycloak-email, johan_van_de_wauw
- **prod** (7): inbo-keycloak-smtp-user-auth-inbo-be, inbo-vbp-biocache-service-email, inbo-vbp-image-service, inbo-vbp-keycloak-email, inbo-vertigis-external-siggis-user, inbo-vertigis-ses-smtp-inbo-argisenterprise-user, inbo-vertigis-ses-smtp-vespawatch-user

### `iam_user_hardware_mfa_enabled` — 20 (STRATEGISCH)

- **shared-infra** (6): inbo-aloft-ecr-deployment, inbo-appsheet-s3, inbo-n2kmonitoring-shared-infra-s3-default, inbo-pure-sync-elsevier-user, joris-bongers, otobo-ses-smtp
- **dev** (3): inbo-vbp-biocache-service-email, inbo-vbp-image-service, inbo-vbp-keycloak-email
- **uat** (4): inbo-vbp-biocache-service-email, inbo-vbp-image-service, inbo-vbp-keycloak-email, johan_van_de_wauw
- **prod** (7): inbo-keycloak-smtp-user-auth-inbo-be, inbo-vbp-biocache-service-email, inbo-vbp-image-service, inbo-vbp-keycloak-email, inbo-vertigis-external-siggis-user, inbo-vertigis-ses-smtp-inbo-argisenterprise-user, inbo-vertigis-ses-smtp-vespawatch-user

### `vpc_endpoint_connections_trust_boundaries` — 9 (REVIEW)

- **shared-infra** (1): vpce-06dfec918937433dc
- **dev** (4): vpce-046bea462bd9d8d1b, vpce-056670b4168f9a6d9, vpce-0823249730edf000d, vpce-089e220ba15c1dfb0
- **uat** (2): vpce-0343d2c46875f5451, vpce-0c687050670c9c5aa
- **prod** (2): vpce-0508bb1f8fa48fd54, vpce-05892ae72609e681f

### `ec2_networkacl_allow_ingress_any_port` — 8 (REVIEW)

- **shared-infra** (2): acl-05809b3f3631fc9bb, acl-0fad35584fdf200f9
- **dev** (2): acl-031c97f07b284f515, acl-0cd81a37a32428da2
- **uat** (2): acl-0ba78d261f869a600, acl-0f5aae098531329ae
- **prod** (2): acl-0315ecacbe3026ab3, acl-0e4f9c972cd192edb

### `iam_role_cross_service_confused_deputy_prevention` — 7 (REVIEW)

- **shared-infra** (1): inbo-socdash-lambda-edge-role
- **uat** (3): inbo-vbp-backup-restore-role, inbo-vbp-species-lists-api-lambda, inbo-watervogels-app-task-role
- **prod** (3): inbo-rattenapp-fotosync-lambda-role, inbo-shop-lambda, inbo-shop-scheduler

### `secretsmanager_automatic_rotation_enabled` — 5 (REVIEW)

- **shared-infra** (1): /inbo/utility/rds/mysql/root
- **dev** (1): /inbo/bookstack/rds/mysql/master
- **uat** (1): /inbo/bookstack/rds/mysql/master
- **prod** (2): /inbo/bookstack/rds/mysql/master, /inbo/dam/rds/mysql/master

### `iam_role_cross_account_readonlyaccess_policy` — 4 (REVIEW)

- **shared-infra** (1): inbo-auditor-role
- **dev** (1): inbo-auditor-role
- **uat** (1): inbo-auditor-role
- **prod** (1): inbo-auditor-role

### `securityhub_enabled` — 2 (REVIEW)

- **shared-infra** (1): hub/unknown
- **dev** (1): hub/unknown

### `rds_instance_protected_by_backup_plan` — 2 (REVIEW)

- **shared-infra** (2): inbo-snipeit-mysql, inbo-utility-shared-infra

### `ec2_securitygroup_allow_ingress_from_internet_to_any_port` — 2 (REVIEW)

- **shared-infra** (2): sg-042bb0ec5df9a0bf8, sg-0d37b7b929577d537

### `ec2_ebs_volume_snapshots_exists` — 2 (REVIEW)

- **shared-infra** (2): vol-0058d94f2c0ab80e7, vol-0b3f7b19c8dd26fba

### `route53_domains_transferlock_enabled` — 1 (CLI)

- **shared-infra** (1): neobiota2026.org

### `route53_dangling_ip_subdomain_takeover` — 1 (REVIEW)

- **shared-infra** (1): Z07544063BQ3MTGPFWWP1/alert.riparias.be./54.228.126.86

### `iam_no_custom_policy_permissive_role_assumption` — 1 (REVIEW)

- **shared-infra** (1): inbo-auditor-role-boundary

### `ec2_ebs_volume_encryption` — 1 (CLI)

- **shared-infra** (1): vol-041c79923a0b2088e

