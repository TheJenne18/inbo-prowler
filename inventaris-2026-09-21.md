# Prowler-inventaris INBO — stand 2026-09-21

**Bron:** Prowler self-hosted (`prowler.inbo.be`), scans van 2026-09-19.
**Filter:** alle tellingen zijn **actief na mutelist** — de Prowler-API past de mutelist niet
toe, `generate_werkplan.py` doet dat lokaal.
**Opgesteld voor:** overleg informatieveiligheid 2026-09-22.

---

## 1. Managementsamenvatting

| | Aantal |
|---|---|
| Actieve findings totaal | **4.419** |
| Waarvan CRITICAL | **3** |
| Waarvan HIGH | **228** |
| Onderdrukt via mutelist (verantwoord) | 931 |
| Ruwe findings uit scan | 5.350 |

Vier zaken die aandacht vragen in het overleg:

1. **Eén van de vier accounts wordt al 71 dagen niet meer gescand** (`inbo-shared-infra`).
   De cijfers voor dat account zijn een momentopname van 2026-07-12. Dat is een blinde vlek,
   geen "0 findings". Zie §2.
2. **Het aantal CRITICAL daalde van 7 naar 3, maar dat is grotendeels géén oplossing.**
   Vier VBP-Solr-findings verdwenen uit de scan terwijl de onderliggende Terraform-code
   ongewijzigd is. Zie §4.
3. **Van de 228 HIGH zijn er 122 (54%) één enkel thema** — onversleutelde EBS-snapshots in
   shared-infra — en die teller komt uit de verouderde scan.
4. **Een kwart van alle findings (1.095, 24,8%) gaat over regio's waar INBO niets draait.**
   Op te ruimen met een gerichte mutelist-uitbreiding, mits zorgvuldig uitgevoerd. Zie §6.

---

## 2. Blinde vlek: shared-infra wordt niet meer gescand

| Account | Laatste completed scan | Ouderdom |
|---|---|---|
| inbo-dev | 2026-09-19 | 2 dagen |
| inbo-uat | 2026-09-19 | 2 dagen |
| inbo-prod | 2026-09-19 | 2 dagen |
| **inbo-shared-infra** | **2026-07-12** | **71 dagen** |

Wat de API toont voor shared-infra:

| Tijdstip | Trigger | Status |
|---|---|---|
| 2026-07-12 20:58 | scheduled | `completed` — laatste geslaagde scan |
| 2026-07-13 20:58 | scheduled | `scheduled`, `scheduled_at` staat nu op 2026-09-21 20:05 |
| 2026-07-14 10:10 | **manual** | `available` — nooit gestart |
| 2026-07-14 10:56 | **manual** | `available` — nooit gestart |
| 2026-07-14 20:05 | scheduled | `available` — nooit gestart |
| daarna | — | **niets meer** |

Kenmerken: `started_at = null` en `progress = 0` op alle vastgelopen scans. Ze worden wel
aangemaakt maar nooit door een worker opgepakt. De twee handmatige triggers van 14 juli
wijzen erop dat iemand toen al probeerde bij te sturen zonder resultaat.

Ook `connection.last_checked_at` staat voor shared-infra op **2026-07-13**, tegenover
2026-09-20 voor de andere drie. Het veld `connected: true` is dus een verouderde waarde,
geen actuele bevestiging.

**Vermoedelijke oorzaak:** de datum valt samen met de Prowler-upgrade naar 5.33.1
(commit `1664883`), waarvan in de vorige sessie is genoteerd dat de apply-status nooit
opnieuw geverifieerd is. Dit is een hypothese, nog niet bevestigd.

**Actie:** oorzaak opzoeken in de self-hosted deployment (worker/celery-queue voor deze
provider) en een verse scan draaien. Zolang dat niet gebeurd is, zijn alle shared-infra-
cijfers hieronder **niet actueel**.

---

## 3. Stand per omgeving

### Actieve findings (na mutelist)

| Severity | shared-infra* | dev | uat | prod | **Totaal** |
|---|---|---|---|---|---|
| CRITICAL | 0 | 0 | 1 | 2 | **3** |
| HIGH | 151 | 19 | 24 | 34 | **228** |
| MEDIUM | 522 | 646 | 682 | 963 | **2.813** |
| LOW | 117 | 299 | 535 | 424 | **1.375** |
| **Totaal** | **790** | **964** | **1.242** | **1.423** | **4.419** |

\* shared-infra = stand 2026-07-12, zie §2.

### Onderdrukt via mutelist

| Severity | shared-infra | dev | uat | prod | **Totaal** |
|---|---|---|---|---|---|
| CRITICAL | 3 | 14 | 14 | 12 | **43** |
| HIGH | 100 | 228 | 265 | 293 | **886** |
| MEDIUM | 2 | 0 | 0 | 0 | **2** |

De mutelist onderdrukt 931 findings, elk met verantwoording in `mutelist-verantwoording.md`.
Het grootste deel zijn geverifieerde false positives (Spring Boot-JDBC-URL's zonder
credentials, library-ruis in `node_modules`) en organisatorisch niet-oplosbare checks
(delegated admin vanuit een member-account geeft `AccessDeniedException`).

### Alleen de actief gescande omgevingen

Laat je shared-infra buiten beschouwing, dan is de actuele stand over dev/uat/prod:
**3 CRITICAL en 77 HIGH.**

---

## 4. CRITICAL — 3 actief

### 4.1 VBP Solr / ZooKeeper-wachtwoord in plaintext — uat

- **Check:** `ecs_task_definitions_no_environment_secrets`
- **Resource:** `inbo-vbp-solr-efs-1:2` (uat)
- **Eigenaar:** VBP-team (extern opgevolgd)
- **Plan:** uitgeschreven in `vbp-solr-zookeeper-secret-plan.md`

**Belangrijke nuance voor het overleg.** Op 2026-09-07 gaf deze check nog 5 findings
(dev 1, uat 1, prod 3). Nu nog 1. Dat is **geen fix**:

- De module `region/common-region/solr-efs/` wordt via één codepad naar dev, uat én prod
  uitgerold (`solr_efs.tf:42`; `node_count = var.aws_env == "prod" ? 3 : 1`, wat exact de
  3 prod-findings van toen verklaart).
- In die module staat op `ecs.tf:76` nog altijd:
  `value = "...-DzkDigestPassword=${jsondecode(data.aws_secretsmanager_secret_version.zookeeper.secret_string)["solr_password"]}"`
- `git log` op dat bestand toont sinds 2026-09-07 **geen enkele wijziging**.

De plaintext-interpolatie zit dus nog in alle drie de omgevingen. Prowler's
secret-detectie is inhoudsgevoelig: of een wachtwoord als "Generic Username and Password"
herkend wordt, hangt af van de waarde zelf. Dev en prod hebben een andere wachtwoordwaarde
dan uat en glippen daardoor door de detectie.

> **Conclusie:** behandel dit als 3 omgevingen met hetzelfde lek, niet als 1. Een dalend
> Prowler-cijfer is hier een detectie-artefact.

Nog steeds geldig uit het bestaande plan: het wachtwoord staat op **twee** plaatsen in de
task definition — de env-var `SOLR_ZK_CREDS_AND_ACLS` (die Prowler ziet) én het inline
`config-init`-commando dat de JAAS-file schrijft (`ecs.tf:224-228`, die Prowler *niet* ziet).
Alleen de env-var aanpakken levert schijnveiligheid op.

**Definitieve verificatie** (vereist AWS-login, niet uitgevoerd):
```
aws ecs describe-task-definition --task-definition inbo-vbp-solr-efs-1 \
  --query 'taskDefinition.containerDefinitions[].environment[?name==`SOLR_ZK_CREDS_AND_ACLS`]'
```
per omgeving draaien.

### 4.2 + 4.3 Shop-lambdas — prod

- **Check:** `awslambda_function_no_secrets_in_code`
- **Resources:** `inbo-shop-prod-create-checkout-session`, `inbo-shop-prod-stripe-webhook`
- **Status:** bewust **niet** gemute in afwachting van beoordeling

Alle gerapporteerde treffers zitten in `node_modules/` — `stripe/cjs/crypto/CryptoProvider.js`,
`stripe/esm/crypto/CryptoProvider.js`, `stripe/types/crypto/crypto.d.ts` en
`@types/node/url.d.ts`. Dat is bibliotheekruis, geen INBO-code.

**Openstaand:** de eigen handler-code van beide lambdas is nog niet regel voor regel
nagelezen. Dat is de enige reden dat ze nog actief staan. Na die controle: muten met
verantwoording, net als de andere library-ruis-findings.

---

## 5. HIGH — 228 actief, per thema en per omgeving

| Check | shared-infra* | dev | uat | prod | Tot | Eigenaar / status |
|---|---|---|---|---|---|---|
| `ec2_ebs_snapshots_encrypted` | 122 | 0 | 0 | 0 | **122** | Jens — plan klaar, teller uit juli-scan |
| `ecs_task_definitions_containers_readonly_access` | 0 | 4 | 7 | 10 | **21** | gedeeld — zie §5.2 |
| `iam_user_with_temporary_credentials` | 6 | 3 | 4 | 7 | **20** | strategisch |
| `iam_user_hardware_mfa_enabled` | 6 | 3 | 4 | 7 | **20** | strategisch |
| `vpc_endpoint_connections_trust_boundaries` | 1 | 4 | 2 | 2 | **9** | networking-repo |
| `ec2_networkacl_allow_ingress_any_port` | 2 | 2 | 2 | 2 | **8** | default-NACLs VPC-module |
| `iam_role_cross_service_confused_deputy_prevention` | 1 | 0 | 3 | 3 | **7** | zie §5.3 |
| `secretsmanager_automatic_rotation_enabled` | 1 | 1 | 1 | 2 | **5** | RDS-master-secrets |
| `iam_role_cross_account_readonlyaccess_policy` | 1 | 1 | 1 | 1 | **4** | `inbo-auditor-role` (bewust?) |
| `securityhub_enabled` | 1 | 1 | 0 | 0 | **2** | Jens — uitrollen dev + shared-infra |
| `rds_instance_protected_by_backup_plan` | 2 | 0 | 0 | 0 | **2** | verifiëren, wsl. stale |
| `ec2_securitygroup_allow_ingress_from_internet_to_any_port` | 2 | 0 | 0 | 0 | **2** | reviewen |
| `ec2_ebs_volume_snapshots_exists` | 2 | 0 | 0 | 0 | **2** | reviewen |
| `route53_domains_transferlock_enabled` | 1 | 0 | 0 | 0 | **1** | eenmalige toggle |
| `route53_dangling_ip_subdomain_takeover` | 1 | 0 | 0 | 0 | **1** | **subdomain-takeoverrisico** |
| `iam_no_custom_policy_permissive_role_assumption` | 1 | 0 | 0 | 0 | **1** | scopen |
| `ec2_ebs_volume_encryption` | 1 | 0 | 0 | 0 | **1** | bastion shared-infra |

\* alle shared-infra-kolommen komen uit de scan van 2026-07-12.

### 5.1 EBS-snapshots (122) — grootste post

Volledig in shared-infra. Plan staat in `ebs-encryptie-plan.md`. Standaard-EBS-encryptie
staat al aan in Terraform; dit zijn historische snapshots die via copy-with-encryption
hercodeerd en daarna verwijderd moeten worden. Voortgang tot nu toe: ckan prod afgerond,
bastion shared-infra (`vol-041c79923a0b2088e`) nog niet.

> Deze teller is 71 dagen oud. Het werkelijke aantal kan intussen anders liggen.

### 5.2 Read-only root filesystem (21)

| Omgeving | Resources |
|---|---|
| dev (4) | `inbo-vbp-grafana:5`, `inbo-watina-app:17`, `inbo-vbp-zk-solr-efs-1:15`, `inbo-vbp-solr-efs-1:16` |
| uat (7) | `inbo-watervogels-app:4`, `riparias-valkey:1`, `riparias-rqworker:7`, `riparias-task:7`, `riparias-django:7`, `inbo-vbp-zk-solr-efs-1:2`, `inbo-vbp-solr-efs-1:2` |
| prod (10) | 3× `inbo-vbp-zk-solr-efs-*:5`, 3× `inbo-vbp-solr-efs-*:6`, `riparias-valkey:1`, `riparias-django:2`, `riparias-rqworker:2`, `riparias-task:3` |

Verdeling: **VBP 11**, **riparias 8**, **watina 1**, **watervogels 1**.
Watina is al gefixt (v1.2.1) maar wacht op apply — dev staat er nog in.
Werkplan in `readonly-rootfs-werkplan.md`.

### 5.3 Confused deputy (7)

| Role | Omgeving | Eigenaar |
|---|---|---|
| `inbo-watervogels-app-task-role` | uat | Jens — PR [#3](https://github.com/inbo/inbo-aws-watervogels-terraform/pull/3) wacht op review + apply |
| `inbo-vbp-species-lists-api-lambda` | uat | VBP-team |
| `inbo-vbp-backup-restore-role` | uat | VBP-team |
| `inbo-shop-lambda` | prod | andere collega |
| `inbo-shop-scheduler` | prod | andere collega |
| `inbo-rattenapp-fotosync-lambda-role` | prod | andere collega |
| `inbo-socdash-lambda-edge-role` | shared-infra | andere collega |

Gedaald van 11 naar 7. Let op dezelfde voorzichtigheid als bij §4.1 — het is niet
geverifieerd dat de vier verdwenen findings ook echt gefixt zijn.

**Uitzondering:** `inbo-socdash-lambda-edge-role` is **Lambda@Edge**. AWS' eigen trust
policy voor Lambda@Edge heeft juist géén condities; `aws:SourceAccount` toevoegen kan de
CloudFront-replicatie breken, en dat blijkt pas bij de volgende deploy. Hier is muten met
verantwoording waarschijnlijk juister dan fixen. Details in `confused-deputy-openstaand.md`.

### 5.4 IAM-gebruikers (40)

`iam_user_with_temporary_credentials` (20) en `iam_user_hardware_mfa_enabled` (20) betreffen
dezelfde gebruikers, verspreid over alle vier accounts (shared-infra 6, dev 3, uat 4, prod 7).
Grotendeels service-accounts (SES, ECR) die per definitie geen hardware-MFA kunnen hebben.
De structurele oplossing is migratie naar Identity Center/OIDC; de tussenoplossing is per
gebruiker beslissen tussen migreren of gericht muten. Dit is de enige groep met een
langere doorlooptijd.

### 5.5 Security Hub staat uit in dev en shared-infra (2)

In uat, prod en het security-account draait Security Hub sinds 2025-09-02. In dev en
shared-infra niet. Dit kwam pas aan het licht toen de blanket-mute op `securityhub_enabled`
in de vorige sessie versmald werd met `Exceptions.Regions: [eu-west-1]`. Uit te rollen via
`inbo-aws-security-hub-terraform`.

### 5.6 Aandachtspunt: dangling DNS-record (1)

`route53_dangling_ip_subdomain_takeover` in shared-infra. Eén finding, maar het risicotype
weegt zwaarder dan het aantal:

- **Record:** `alert.riparias.be.` → `54.228.126.86`
- **Hosted zone:** `Z07544063BQ3MTGPFWWP1`

Het A-record wijst naar een IP dat niet meer bij INBO in gebruik is. Wie dat adres in
eu-west-1 opnieuw toegewezen krijgt, bedient `alert.riparias.be`. Uit de juli-scan, dus
**eerst verifiëren of het record nog bestaat** — en zo ja, verwijderen of herstellen.

Dezelfde check-regio bevat ook `route53_domains_transferlock_enabled` op
`neobiota2026.org`: transfer lock staat uit. Eenmalige toggle in Route53 Domains.

---

## 6. MEDIUM en LOW — 4.188

Geen actielijst, wel het beeld. De top van de MEDIUM-findings:

| Check | shared-infra | dev | uat | prod | Tot |
|---|---|---|---|---|---|
| `cloudwatch_log_group_kms_encryption_enabled` | 27 | 25 | 43 | 213 | 308 |
| `secretsmanager_secret_rotated_periodically` | 15 | 70 | 72 | 86 | 243 |
| `cloudwatch_log_group_retention_policy_specific_days_enabled` | 19 | 35 | 56 | 69 | 179 |
| `trustedadvisor_errors_and_warnings` | 30 | 25 | 35 | 51 | 141 |
| `s3_bucket_no_mfa_delete` | 12 | 21 | 26 | 32 | 91 |
| `ecr_repositories_tag_immutability` | 58 | 31 | 0 | 1 | 90 |
| `s3_bucket_server_access_logging_enabled` | 12 | 21 | 25 | 31 | 89 |
| `s3_bucket_secure_transport_policy` | 11 | 19 | 25 | 28 | 83 |

### 6.1 Een kwart van alle findings gaat over ongebruikte regio's

| Severity | Buiten eu-west-1 | Aandeel van alle actieve |
|---|---|---|
| CRITICAL | 0 | — |
| HIGH | 2 | 0,9% |
| MEDIUM | 723 | 25,7% |
| LOW | 370 | 26,9% |
| **Totaal** | **1.095** | **24,8%** |

Geverifieerd: de scandata bevat exact **17 regio's**, en checks als `inspector2_is_enabled`
geven precies één finding per regio per account. Dit zijn regio-brede checks die afgaan op
regio's waar INBO geen infrastructuur heeft.

De grootste posten buiten eu-west-1:

| Check | Sev | Aantal |
|---|---|---|
| `trustedadvisor_errors_and_warnings` | MEDIUM | 141 |
| `rds_instance_event_subscription_security_groups` | MEDIUM | 64 |
| `rds_instance_critical_event_subscription` | MEDIUM | 64 |
| `inspector2_is_enabled` | MEDIUM | 64 |
| `drs_job_exist` | MEDIUM | 64 |
| `config_recorder_all_regions_enabled` | MEDIUM | 64 |
| `bedrock_model_invocation_logging_enabled` | MEDIUM | 64 |
| `rds_instance_event_subscription_parameter_groups` | LOW | 64 |
| `accessanalyzer_enabled` | LOW | 64 |
| `rds_cluster_critical_event_subscription` | MEDIUM | 48 |
| `bedrock_guardrails_configured` | MEDIUM | 48 |
| `sagemaker_*` (3 checks) | LOW | 144 |

> **Waarschuwing — doe dit niet met één blanket-regel.** De 2 HIGH buiten eu-west-1 zijn
> Route53-findings in `us-east-1`, en Route53 is een **globale** service die daar nu eenmaal
> rapporteert. Eén van die twee is de subdomain-takeover uit §5.6. Een regel die alles buiten
> eu-west-1 onderdrukt, verbergt precies die finding.
>
> De juiste aanpak is **per check** muten met `Regions` op de niet-gebruikte regio's, en
> globale services (Route53, IAM, CloudFront, Organizations, WAF-global) expliciet
> buiten de regel houden. Verwachte opbrengst: ruim 1.000 findings weg, zonder verlies
> van zicht.

Dit is ook een argument om in AWS zelf de ongebruikte regio's te deactiveren waar dat kan —
dan verdwijnen de findings bij de bron in plaats van via een mutelist.

### 6.2 Inhoudelijk relevante MEDIUM-groepen

Na aftrek van de regio-ruis blijven twee groepen over die de moeite lonen:

- **KMS-encryptie op CloudWatch-loggroepen** (308, waarvan 213 in prod) — structureel op te
  lossen in de gedeelde Terraform-modules.
- **Retentiebeleid op loggroepen** (179) — zelfde aanpak, en raakt ook kostenbeheersing.

---

## 7. Wat er veranderde sinds 2026-09-07

| | 2026-09-07 | 2026-09-21 | Verschil |
|---|---|---|---|
| CRITICAL actief | 7 | 3 | −4 (detectie, geen fix — §4.1) |
| HIGH actief | 232 | 228 | −4 |
| Gemute CRITICAL | 18 → 43 | 43 | — |

De vorige sessie deed het zware werk: 31 → 7 CRITICAL en 284 → 232 HIGH, vrijwel volledig
door geverifieerde false positives te muten. Sindsdien is er inhoudelijk weinig bewogen,
en de vier "verdwenen" criticals verdienen scepsis in plaats van een vinkje.

---

## 8. Voorstel van actielijst

**Blokkerend voor een betrouwbaar beeld**
1. shared-infra opnieuw laten scannen — eerst uitzoeken waarom de worker de scans niet
   oppakt sinds de 5.33.1-upgrade. Zolang dit open staat is één van de vier accounts
   ongemeten, goed voor 790 van de 4.419 bekende findings (18%) — en dat cijfer zegt
   alleen iets over wat we in juli wisten.

**Eigen werk, afrondbaar**
2. Watervogels-PR #3 laten reviewen en applyen (1 HIGH).
3. Security Hub uitrollen in dev en shared-infra (2 HIGH).
4. Handler-code van de 2 shop-lambdas nalezen en daarna muten (2 CRITICAL).
5. Bastion shared-infra EBS-volume hercoderen (1 HIGH).
6. Watina-app v1.2.1 applyen (1 HIGH).

**Bij anderen beleggen**
7. VBP-team: Solr/ZooKeeper-wachtwoord — met de nuance dat het **3 omgevingen** betreft en
   dat er **twee** plaatsen in de task definition zijn (§4.1).
8. Collega's: 3 confused-deputy-roles (shop ×2, rattenapp) + beslissing over socdash
   Lambda@Edge.

**Grotere trajecten**
9. IAM-service-accounts → Identity Center/OIDC (40 HIGH).
10. Read-only rootfs voor riparias (8) en VBP (11).
11. Regio-ruis opruimen: per check muten buiten eu-west-1, met globale services uitgezonderd (~1.095 findings). Overweeg ongebruikte regio's in AWS te deactiveren.
12. KMS-encryptie + retentie op CloudWatch-loggroepen structureel in de gedeelde modules.
