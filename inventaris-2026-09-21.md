# Prowler-inventaris INBO — stand 2026-09-21

**Bron:** Prowler self-hosted (`prowler.inbo.be`), 5 providers: 4 AWS-accounts + de
GitHub-organisatie `inbo`. AWS-scans van 2026-09-19, GitHub van 2026-07-12.
**Filter:** alle tellingen zijn **actief na mutelist** — de Prowler-API past de mutelist niet
toe, `generate_werkplan.py` doet dat lokaal.
**Opgesteld voor:** overleg informatieveiligheid 2026-09-22.

---

## 1. Managementsamenvatting

| | AWS (4 accounts) | GitHub (`inbo`) | Totaal |
|---|---|---|---|
| Actieve findings | **4.297** | **9.201** | **13.498** |
| Waarvan CRITICAL | 3 | 0 | **3** |
| Waarvan HIGH | 106 | 5.180 | **5.286** |
| Onderdrukt via mutelist | 1.053 | 0 | 1.053 |
| Ruw uit scan | 5.350 | 9.201 | 14.551 |

> GitHub levert twee derde van alle findings en wordt door de mutelist **niet** geraakt —
> die is AWS-only. Maar de aard verschilt fundamenteel: het zijn 19 checks over 617
> repository's, geen 9.201 losse problemen. Zie §7.

Vijf zaken die aandacht vragen in het overleg:

1. **Twee van de vijf providers scannen niet meer sinds half juli** — `inbo-shared-infra`
   (71 dagen) en de GitHub-organisatie `inbo` (71 dagen). Beide cijferreeksen zijn een
   momentopname van 2026-07-12. Dat is een blinde vlek, geen "0 findings". Zie §2.
2. **Het aantal CRITICAL daalde van 7 naar 3, maar dat is grotendeels géén oplossing.**
   Vier VBP-Solr-findings verdwenen uit de scan terwijl de onderliggende Terraform-code
   ongewijzigd is. Zie §4.
3. **122 EBS-snapshot-findings zijn op 2026-09-21 tijdelijk gemute** tot 2026-12-21. Ze
   vormden 54% van alle HIGH en overheersten elke rapportage. Het is een apart traject, geen
   accepted risk — de mute vervalt automatisch. Daardoor gaat HIGH van 228 naar **106**, wat
   het werkelijke werk zichtbaar maakt. Zie §5.1.
4. **Een kwart van alle AWS-findings (1.095, 25,5%) gaat over regio's waar INBO niets
   draait.** Op te ruimen met een gerichte mutelist-uitbreiding, mits zorgvuldig
   uitgevoerd. Zie §6.
5. **Goed nieuws op GitHub:** de enige CRITICAL uit het actiedocument van mei —
   organisatie-brede 2FA — staat nu op PASS. Zie §7.

---

## 2. Blinde vlek: twee providers scannen niet meer

| Provider | Type | Laatste completed scan | Ouderdom |
|---|---|---|---|
| inbo-dev | aws | 2026-09-19 | 2 dagen |
| inbo-uat | aws | 2026-09-19 | 2 dagen |
| inbo-prod | aws | 2026-09-19 | 2 dagen |
| **inbo-shared-infra** | aws | **2026-07-12** | **71 dagen** |
| **inbo-github** | github | **2026-07-12** | **71 dagen** |

Beide vielen stil op **dezelfde dag**, 12 juli. Dat maakt een toevallige samenloop
onwaarschijnlijk en wijst op één gemeenschappelijke oorzaak in de self-hosted deployment.

### 2.1 shared-infra — scans worden nooit opgepakt

Wat de API toont:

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

### 2.2 GitHub — een scan hangt sinds 13 juli in `executing`

| Tijdstip | Trigger | Status |
|---|---|---|
| 2026-07-12 15:50 | scheduled | `completed` — laatste geslaagde scan (617 resources) |
| 2026-07-13 15:50 | scheduled | **`executing`, progress 0** — vastgelopen halverwege |
| 2026-07-15 14:34 | scheduled | `available` — nooit gestart |
| 2026-07-15 14:34 | scheduled | `scheduled` |
| daarna | — | **niets meer** |

Het verschil met shared-infra is veelzeggend: hier heeft een worker de scan **wél**
opgepakt (`executing`) en is er vervolgens mee gestopt. Zo'n blijvend hangende taak
blokkeert doorgaans de volgende scans voor dezelfde provider.

`connection.last_checked_at` staat op 2026-07-14.

### 2.3 Oorzaak en actie

**Vermoedelijke oorzaak:** de datum valt samen met de Prowler-upgrade naar 5.33.1
(commit `1664883`), waarvan in de vorige sessie is genoteerd dat de apply-status nooit
opnieuw geverifieerd is. Twee providers die op dezelfde dag stilvallen — één met een taak
die blijft hangen in `executing` — past bij een worker die na de upgrade niet correct
herstart is. Dit is een hypothese, nog niet bevestigd.

**Actie:** oorzaak opzoeken in de self-hosted deployment (worker/celery-queue), de hangende
`executing`-scan opruimen en beide providers opnieuw laten scannen. Zolang dat niet gebeurd
is, zijn alle shared-infra- én GitHub-cijfers in dit document **niet actueel**.

---

## 3. Stand per omgeving

### Actieve findings (na mutelist)

| Severity | shared-infra* | dev | uat | prod | **Totaal** |
|---|---|---|---|---|---|
| CRITICAL | 0 | 0 | 1 | 2 | **3** |
| HIGH | 29 | 19 | 24 | 34 | **106** |
| MEDIUM | 522 | 646 | 682 | 963 | **2.813** |
| LOW | 117 | 299 | 535 | 424 | **1.375** |
| **Totaal** | **668** | **964** | **1.242** | **1.423** | **4.297** |

\* shared-infra = stand 2026-07-12, zie §2.

### Onderdrukt via mutelist

| Severity | shared-infra | dev | uat | prod | **Totaal** |
|---|---|---|---|---|---|
| CRITICAL | 3 | 14 | 14 | 12 | **43** |
| HIGH | 222 | 228 | 265 | 293 | **1.008** |
| MEDIUM | 2 | 0 | 0 | 0 | **2** |

De mutelist onderdrukt 1.053 findings, elk met verantwoording in `mutelist-verantwoording.md`.
**Daarvan zijn er 122 tijdelijk**, met een vervaldatum (zie §5.1).
Het grootste deel zijn geverifieerde false positives (Spring Boot-JDBC-URL's zonder
credentials, library-ruis in `node_modules`) en organisatorisch niet-oplosbare checks
(delegated admin vanuit een member-account geeft `AccessDeniedException`).

### Alleen de actief gescande omgevingen

Laat je shared-infra buiten beschouwing, dan is de actuele stand over dev/uat/prod:
**3 CRITICAL en 77 HIGH.** Die 77 is nu ook 73% van het totaal, in plaats van een derde —
de snapshot-mute haalt de vertekening weg.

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

## 5. HIGH — 106 actief, per thema en per omgeving

| Check | shared-infra* | dev | uat | prod | Tot | Eigenaar / status |
|---|---|---|---|---|---|---|
| ~~`ec2_ebs_snapshots_encrypted`~~ | *(122)* | 0 | 0 | 0 | *tijdelijk gemute* | Jens — vervalt 2026-12-21, zie §5.1 |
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

### 5.1 EBS-snapshots (122) — tijdelijk gemute tot 2026-12-21

Volledig in shared-infra. Plan staat in `ebs-encryptie-plan.md`. Standaard-EBS-encryptie
staat al aan in Terraform; dit zijn historische snapshots die via copy-with-encryption
hercodeerd en daarna verwijderd moeten worden. Voortgang tot nu toe: ckan prod afgerond,
bastion shared-infra (`vol-041c79923a0b2088e`) nog niet.

**Op 2026-09-21 tijdelijk gemute.** Ze waren 54% van alle HIGH en overheersten elke
rapportage; de 106 overige findings vielen erin weg. Dit is uitdrukkelijk **geen accepted
risk** — het is een apart traject dat los loopt van de rest.

De mute heeft een **vervaldatum** en verloopt automatisch:

```yaml
ec2_ebs_snapshots_encrypted:
  Regions: [eu-west-1]
  Resources: ['snap-*']
  Expiration_Date: '2026-12-21'
  Description: '122 historische onversleutelde snapshots; apart traject, zie ebs-encryptie-plan.md'
```

`Expiration_Date` is een **INBO-lokale uitbreiding** — Prowler kent dit veld niet en
weigert de mutelist ermee (HTTP 400). Upload daarom de uitvoer van `export_mutelist.py`,
dat enkel dit veld wegstrijkt. `generate_werkplan.py` filtert lokaal en negeert een mute
zodra de datum verstreken is. Na 2026-12-21 komen deze findings vanzelf terug, zonder dat
iemand eraan moet denken. Tot dan staan ze in de sectie **"Tijdelijke mutes"** bovenaan
`findings-werkplan.md` — onderdrukt, niet onzichtbaar.

> **Twee kanttekeningen.** Het patroon is `snap-*`, dus ook *nieuwe* onversleutelde
> snapshots in shared-infra vallen eronder. Aanvaardbaar zolang default-encryptie in
> Terraform aan staat, maar wel de reden om de datum niet zomaar te verlengen. En: de teller
> van 122 komt uit de scan van 2026-07-12 — shared-infra wordt sindsdien niet gescand (§2.1).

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

### 5.7 Alternatieve snede: HIGH per project

Dezelfde findings, maar gegroepeerd naar wie ze moet oplossen in plaats van naar check.
De 122 gemute snapshots staan er doorstreept bij, zodat de verhouding zichtbaar blijft.

| Project | shared-infra* | dev | uat | prod | **Tot** | Waarover het gaat |
|---|---|---|---|---|---|---|
| ~~*Platform — EBS-snapshots*~~ | *(122)* | 0 | 0 | 0 | *gemute* | tijdelijk onderdrukt tot 2026-12-21 (§5.1) |
| **VBP** | 0 | 9 | 10 | 12 | **31** | rootfs, confused deputy, 3 service-users |
| *Platform — netwerk* | 5 | 6 | 4 | 4 | **19** | NACLs, VPC-endpoints, security groups |
| **Riparias** | 1 | 0 | 4 | 4 | **9** | rootfs op 4 containers + dangling DNS |
| **VertiGIS / ArcGIS** | 0 | 0 | 0 | 6 | **6** | 3 IAM-users met access keys |
| *Platform — IAM/audit* | 2 | 1 | 1 | 1 | **5** | `inbo-auditor-role` + boundary |
| **Persoonlijke IAM-users** | 2 | 0 | 2 | 0 | **4** | 2 personen met access keys |
| **Bookstack** | 0 | 1 | 1 | 1 | **3** | RDS-master-secret zonder rotatie |
| *Platform — EBS-volumes* | 3 | 0 | 0 | 0 | **3** | bastion onversleuteld + 2 zonder snapshot |
| *Platform — monitoring* | 1 | 1 | 0 | 0 | **2** | Security Hub staat uit |
| **Utility** | 2 | 0 | 0 | 0 | **2** | backup plan + secret-rotatie |
| **OTOBO** | 2 | 0 | 0 | 0 | **2** | SES-SMTP-user |
| **Pure / Elsevier-sync** | 2 | 0 | 0 | 0 | **2** | sync-user |
| **N2K-monitoring** | 2 | 0 | 0 | 0 | **2** | S3-user |
| **AppSheet** | 2 | 0 | 0 | 0 | **2** | S3-user |
| **Aloft** | 2 | 0 | 0 | 0 | **2** | ECR-deployment-user |
| **Watervogels** | 0 | 0 | 2 | 0 | **2** | rootfs + confused deputy |
| **Keycloak (centraal)** | 0 | 0 | 0 | 2 | **2** | SMTP-user |
| **Shop** | 0 | 0 | 0 | 2 | **2** | confused deputy ×2 |
| **Watina** | 0 | 1 | 0 | 0 | **1** | rootfs (fix wacht op apply) |
| **Neobiota 2026** | 1 | 0 | 0 | 0 | **1** | transfer lock uit |
| **Snipe-IT** | 1 | 0 | 0 | 0 | **1** | geen backup plan |
| **SOC-dashboard** | 1 | 0 | 0 | 0 | **1** | confused deputy (Lambda@Edge) |
| **DAM** | 0 | 0 | 0 | 1 | **1** | RDS-secret zonder rotatie |
| **Rattenapp** | 0 | 0 | 0 | 1 | **1** | confused deputy |

\* shared-infra = juli-data. *Cursief* = platformbreed, geen projecteigenaar.

**Wat dit laat zien.** Na aftrek van de gemute snapshots en 29 platformfindings blijven er
**77 findings met een projecteigenaar** — van de 106 actieve HIGH. Daarvan zit **31 bij VBP** — dat is 40%. VBP plus
Riparias samen is 40 van de 77, meer dan de helft.

De staart is lang en ondiep: elf projecten hebben 1 of 2 findings, en die zijn bijna allemaal
van hetzelfde type — één IAM-service-account met access keys in plaats van een role. Dat is
geen elf losse problemen maar één patroon.

#### Waarom per check

| Check | Waarom het faalt |
|---|---|
| `ec2_ebs_snapshots_encrypted` *(gemute)* | Snapshots van vóór default-EBS-encryptie. AWS kan niet in-place versleutelen: kopiëren mét encryptie, daarna de oude verwijderen. |
| `ecs_task_definitions_containers_readonly_access` | `readonlyRootFilesystem` staat niet op `true` in de task definition. Een container kan dus zijn eigen filesystem schrijven. |
| `iam_user_with_temporary_credentials` | Een IAM-user met langlevende access keys in plaats van tijdelijke STS-credentials via een role. |
| `iam_user_hardware_mfa_enabled` | Zelfde users: geen hardware-MFA. Voor service-accounts per definitie onmogelijk — die horen geen user te zijn. |
| `vpc_endpoint_connections_trust_boundaries` | De endpoint-policy laat principals buiten het eigen account toe. |
| `ec2_networkacl_allow_ingress_any_port` | De default-NACL van de VPC-module laat alle inkomend verkeer toe; er zijn geen eigen NACL-regels. |
| `iam_role_cross_service_confused_deputy_prevention` | Assume role policy met een `Service`-principal zonder `aws:SourceAccount`. Elke andere tenant die de ARN kent kan de service vragen de rol aan te nemen. |
| `secretsmanager_automatic_rotation_enabled` | RDS-master-secret zonder automatische rotatie. |
| `iam_role_cross_account_readonlyaccess_policy` | De beheerde policy `ReadOnlyAccess` is cross-account gekoppeld; die is breder dan meestal bedoeld. |
| `securityhub_enabled` | Security Hub staat uit in eu-west-1. |
| `rds_instance_protected_by_backup_plan` | De instance valt onder geen enkel AWS Backup-plan. |
| `ec2_securitygroup_allow_ingress_from_internet_to_any_port` | Security group met `0.0.0.0/0` op alle poorten. |
| `ec2_ebs_volume_snapshots_exists` | Volume zonder enige snapshot. |
| `route53_domains_transferlock_enabled` | Transfer lock uit: het domein kan zonder extra drempel weggetransfereerd worden. |
| `route53_dangling_ip_subdomain_takeover` | A-record wijst naar een IP dat INBO niet meer bezit. |
| `iam_no_custom_policy_permissive_role_assumption` | Custom policy staat een te brede `sts:AssumeRole` toe. |
| `ec2_ebs_volume_encryption` | Volume van vóór default-encryptie. |

> **Nog niet toegewezen:** de 122 EBS-snapshots staan hier als platformpost omdat de
> fetch-JSON geen tags bewaart. Via de `/resources`-endpoint zijn ze wél te herleiden naar
> hun bronvolume (`metadata.volume`) en dus naar een project. Dat vraagt een ontgrendelde
> 1Password-sessie; zie de noot onderaan §5.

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
| HIGH | 2 | 1,9% |
| MEDIUM | 723 | 25,7% |
| LOW | 370 | 26,9% |
| **Totaal** | **1.095** | **25,5%** |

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

---

## 7. GitHub-organisatie `inbo` — 9.201 findings over 617 repository's

**Belangrijke nuance vooraf.** 9.201 klinkt als twee derde van het hele probleem, maar het
zijn **19 checks** uitgesmeerd over **617 repository's**. Vermenigvuldig een organisatiebrede
instelling die ontbreekt met 616 repo's en je hebt 616 findings — één beslissing, niet 616
problemen. De mutelist raakt dit niet: die is AWS-only, alle 9.201 staan op `muted: false`.

Scan van 2026-07-12: 9.201 FAIL tegenover 2.164 PASS, over **24 gedraaide checks** waarvan
er 19 falen.

> **Correctie (2026-09-22).** Het actiedocument van mei telde 32 checks. Dertien daarvan
> staan niet in de juli-scan. Dat is deels echt opgelost en deels een blinde vlek:
>
> - **Echt opgelost:** `repository_dependency_scanning_enabled` — **584 PASS, 0 FAIL**.
>   In mei faalden 376 repo's op Dependabot-alerts. Dat is dus org-breed aangezet.
> - **Blinde vlek:** alle afzonderlijke GitHub Actions-checks uit het mei-document
>   (unpinned actions 356, template-injection 180, excessive permissions 162, dangerous
>   triggers, `GITHUB_ENV`, cache poisoning, artipacked, secrets-inherit) bestaan niet meer
>   als aparte check. Er is nu één samengestelde `githubactions_workflow_security_scan`, en
>   die geeft **616 PASS, 0 FAIL**. Dat ~880 findings in één keer verdampen bij een
>   checkset-wijziging is geen bewijs dat de workflows gehard zijn — waarschijnlijk dekt de
>   nieuwe check minder. Behandelen als ongemeten, niet als afgerond.

### 7.1 Wat er op organisatieniveau staat

| Check | Sev | Status |
|---|---|---|
| `organization_members_mfa_required` | CRITICAL | **PASS** — opgelost sinds mei |
| `organization_default_repository_permission_strict` | HIGH | PASS |
| `organization_repository_deletion_limited` | HIGH | PASS |
| `repository_dependency_scanning_enabled` | HIGH | **PASS** (584) — opgelost sinds mei |
| `organization_repository_creation_limited` | HIGH | **FAIL** |
| `organization_verified_badge` | MEDIUM | **FAIL** |

Het actiedocument `prowler-scripts/inbo-github-rollout/02-actiedocument-inbo-github.md`
(mei 2026) opende met 1 CRITICAL: organisatie-brede 2FA niet afgedwongen. **Die staat nu op
PASS.** Dat is de duidelijkste vooruitgang in dit hele rapport en mag in het overleg genoemd
worden.

Resteert op organisatieniveau: repository-creatie beperken tot owners (HIGH) en de verified
badge aanvragen (MEDIUM). Beide zijn eenmalige instellingen door een organization owner.

### 7.2 Repository-checks — de 9.199 overige

| Check | Sev | Repo's | % |
|---|---|---|---|
| `repository_immutable_releases_enabled` | HIGH | 616 | 99,8% |
| `repository_default_branch_requires_signed_commits` | HIGH | 616 | 99,8% |
| `repository_default_branch_requires_linear_history` | LOW | 616 | 99,8% |
| `repository_default_branch_requires_multiple_approvals` | MEDIUM | 615 | 99,7% |
| `repository_default_branch_requires_conversation_resolution` | MEDIUM | 614 | 99,5% |
| `repository_secret_scanning_enabled` | HIGH | 613 | 99,4% |
| `repository_default_branch_requires_codeowners_review` | HIGH | 612 | 99,2% |
| `repository_default_branch_dismisses_stale_reviews` | HIGH | 611 | 99,0% |
| `repository_has_codeowners_file` | MEDIUM | 610 | 98,9% |
| `repository_default_branch_protection_applies_to_admins` | HIGH | 601 | 97,4% |
| `repository_default_branch_status_checks_required` | HIGH | 561 | 90,9% |
| `repository_branch_delete_on_merge_enabled` | LOW | 521 | 84,4% |
| `repository_default_branch_disallows_force_push` | HIGH | 476 | 77,1% |
| `repository_default_branch_protection_enabled` | HIGH | 473 | 76,7% |
| `repository_default_branch_deletion_disabled` | MEDIUM | 473 | 76,7% |
| `repository_public_has_securitymd_file` | LOW | 304 | 49,3% |
| `repository_inactive_not_archived` | MEDIUM | 267 | 43,3% |

De verdeling is extreem vlak: 460 van de 617 repo's hebben 15, 16 of 17 findings. Er is geen
handvol probleemrepo's — het geldt vrijwel overal, dus het is beleid dat ontbreekt, geen
achterstand per project.

### 7.3 Drie ingrepen dekken het grootste deel

1. **Branch protection als organisatie-ruleset.** **Elf** van de zeventien
   repository-checks gaan over de default branch — samen **6.268 findings**, 68% van het
   GitHub-totaal. GitHub ondersteunt organisatiebrede rulesets die je één keer definieert
   en op alle repo's toepast. Laat je signed commits er bewust uit (zie §7.4), dan blijft
   **5.652** over in één ingreep.
2. **Secret scanning organisatiebreed aanzetten** (613 repo's, HIGH). Eén instelling onder
   *Code security and analysis*, met "enable for all repositories" plus "automatically
   enable for new repositories". Dit is de check met de hoogste directe veiligheidswaarde:
   het gaat om lekkende credentials in broncode.
3. **267 inactieve repo's archiveren** (43%). Dat is op zich hygiëne, maar gearchiveerde
   repo's zijn read-only en vallen grotendeels buiten de resterende checks. Te verifiëren
   of Prowler ze daarna overslaat — zo ja, verdwijnt hiermee een fors deel van de rest.

### 7.4 Kanttekeningen

- `repository_default_branch_requires_signed_commits` (616) vraagt commit signing. Dat
  organisatiebreed verplichten zonder voorbereiding (GPG/SSH-sleutels bij iedereen, CI-bots
  die ook moeten tekenen) breekt workflows. Behandelen als apart traject, niet meenemen in
  de eerste ruleset.
- `repository_immutable_releases_enabled` (616) is een relatief nieuwe GitHub-feature;
  waarschijnlijk staat die nergens aan omdat ze nooit bewust uitgezet is.
- **Minstens** 304 repo's zijn publiek — dat is het aantal dat
  `repository_public_has_securitymd_file` vlagt, dus publieke repo's die al een
  SECURITY.md hebben zitten er niet bij. Voor die publieke helft wegen secret scanning en
  branch protection zwaarder dan voor de private.
- Het bestaande actiedocument is gebaseerd op een oudere scan (9.922 findings, 32 checks,
  582 repo's). Het aantal repo's groeide naar 617, het aantal falende checks daalde van 32
  naar 19. Het document is dus deels ingehaald en verdient een update na een verse scan.

## 8. Wat er veranderde sinds 2026-09-07

| | 2026-09-07 | 2026-09-21 | Verschil |
|---|---|---|---|
| CRITICAL actief | 7 | 3 | −4 (detectie, geen fix — §4.1) |
| HIGH actief | 232 | 228 | −4 |
| HIGH na snapshot-mute | — | **106** | −122 (onderdrukt, niet opgelost) |
| Gemute CRITICAL | 18 → 43 | 43 | — |

De vorige sessie deed het zware werk: 31 → 7 CRITICAL en 284 → 232 HIGH, vrijwel volledig
door geverifieerde false positives te muten. Sindsdien is er inhoudelijk weinig bewogen,
en de vier "verdwenen" criticals verdienen scepsis in plaats van een vinkje.

### GitHub, ten opzichte van het actiedocument van mei 2026

| | mei 2026 | juli 2026 | Verschil |
|---|---|---|---|
| Findings | 9.922 | 9.201 | −721 |
| Falende checks | 32 | 19 | **−13** |
| Repository's | 582 | 617 | +35 |
| CRITICAL | 1 | **0** | **−1 (echt opgelost)** |

Ondanks 35 repo's erbij daalde het aantal findings, en er verdwenen 13 volledige checks uit
de faallijst. Daar is dus wél inhoudelijk gewerkt tussen mei en juli — met 2FA als
duidelijkste resultaat. De GitHub-cijfers van juli zijn intussen wel 71 dagen oud (§2.2),
dus de huidige stand kan gunstiger zijn dan hier getoond.

---

## 9. Voorstel van actielijst

**Blokkerend voor een betrouwbaar beeld**
1. shared-infra **en** de GitHub-provider opnieuw laten scannen — eerst uitzoeken waarom de
   worker sinds de 5.33.1-upgrade geen scans meer oppakt en waarom er een GitHub-scan in
   `executing` blijft hangen. Zolang dit open staat zijn twee van de vijf providers
   ongemeten: samen 9.869 van de 13.498 bekende findings (73%), allemaal juli-data.

**Eigen werk, afrondbaar**
2. Watervogels-PR #3 laten reviewen en applyen (1 HIGH).
3. Security Hub uitrollen in dev en shared-infra (2 HIGH).
4. Handler-code van de 2 shop-lambdas nalezen en daarna muten (2 CRITICAL).
5. Bastion shared-infra EBS-volume hercoderen (1 HIGH).
   *De 122 snapshots zijn tijdelijk gemute tot 2026-12-21 — herzien vóór die datum (§5.1).*
6. Watina-app v1.2.1 applyen (1 HIGH).

**Bij anderen beleggen**
7. VBP-team: Solr/ZooKeeper-wachtwoord — met de nuance dat het **3 omgevingen** betreft en
   dat er **twee** plaatsen in de task definition zijn (§4.1).
8. Collega's: 3 confused-deputy-roles (shop ×2, rattenapp) + beslissing over socdash
   Lambda@Edge.

**GitHub (§7)**
9. Repository-creatie beperken tot owners + verified badge aanvragen — twee eenmalige
   org-instellingen.
10. Secret scanning organisatiebreed aanzetten, inclusief "enable for new repositories"
    (613 repo's, hoogste directe veiligheidswaarde).
11. Branch protection uitrollen als organisatie-ruleset (5.652 findings). Signed commits
    er bewust buiten houden (616), als apart traject.
12. 267 inactieve repo's archiveren.
13. Actiedocument `02-actiedocument-inbo-github.md` actualiseren na een verse scan.

**Grotere trajecten**
14. IAM-service-accounts → Identity Center/OIDC (40 HIGH).
15. Read-only rootfs voor riparias (8) en VBP (11).
16. Regio-ruis opruimen: per check muten buiten eu-west-1, met globale services uitgezonderd (~1.095 findings). Overweeg ongebruikte regio's in AWS te deactiveren.
17. KMS-encryptie + retentie op CloudWatch-loggroepen structureel in de gedeelde modules.
