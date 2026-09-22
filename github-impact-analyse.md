# GitHub-hardening — impactanalyse per ingreep

**Opgesteld:** 2026-09-22
**Basis:** Prowler-scan `inbo-github` van 2026-07-12 (617 repo's, 24 checks, 11.365 findings),
verrijkt met **actuele** repo-metadata uit de GitHub API van vandaag (636 repo's).
**Detaildata:** `gh-impact-per-repo.csv` — één regel per repo, met status per check.

---

## 1. Twee aannames die niet klopten

Ik had deze eerder als advies gegeven. Beide zijn nu getoetst en onjuist gebleken.

### 1.1 "Archiveer de 267 inactieve repo's, dat halveert de scope"

**Fout.** Archiveren haalt een repo **niet** uit de Prowler-scope.

Bewijs: 32 repo's waren al vóór 2026-07-12 gearchiveerd. Alle 32 zitten gewoon in de scan,
met gemiddeld **14,3 FAIL** per stuk tegenover 14,9 voor het hele bestand. Voorbeeld `sas`
(gearchiveerd 2026-01-14): 13 FAIL, waaronder secret scanning, CODEOWNERS en zes
branch-protectionchecks.

Archiveren lost dus precies één check op — `repository_inactive_not_archived`, goed voor
**267 findings** — en niet de ~3.900 andere findings op die repo's.

> Het blijft zinvol als hygiëne: een gearchiveerde repo is read-only, dus er komt geen nieuwe
> code meer in. Maar reken het niet mee als findingreductie.

### 1.2 "Eén organisatie-ruleset dekt 5.652 findings af"

**Onbevestigd, en waarschijnlijk te optimistisch.**

De 143 repo's die `repository_default_branch_protection_enabled` halen, gebruiken allemaal
**klassieke branch protection**. Bij elke repo die ik bekeek is `/rulesets` leeg — er is in
de hele organisatie geen enkele ruleset in gebruik.

Daarbij mappen Prowler's checknamen één-op-één op de velden van de *klassieke*
branch-protection-API:

| Prowler-check | Klassiek API-veld |
|---|---|
| `requires_signed_commits` | `required_signatures.enabled` |
| `protection_applies_to_admins` | `enforce_admins.enabled` |
| `requires_linear_history` | `required_linear_history.enabled` |
| `disallows_force_push` | `allow_force_pushes.enabled` |
| `deletion_disabled` | `allow_deletions.enabled` |
| `requires_conversation_resolution` | `required_conversation_resolution.enabled` |
| `dismisses_stale_reviews` | `required_pull_request_reviews.dismiss_stale_reviews` |
| `requires_codeowners_review` | `…require_code_owner_reviews` |
| `requires_multiple_approvals` | `…required_approving_review_count` |
| `status_checks_required` | `required_status_checks.contexts` |

Het is dus goed mogelijk dat Prowler alleen de klassieke API leest en een org-ruleset
**niet** ziet. Dan rol je een ruleset uit, verandert er in de rapportage niets, en denkt
iedereen dat het niet gewerkt heeft.

**Goedkope test vóór de uitrol:** zet een ruleset op één repo, draai een scan, kijk of de
finding verdwijnt. Kost een half uur en bepaalt de hele aanpak.

---

## 2. Licentie: secret scanning kan maar voor de helft

De organisatie zit op het **Team**-plan (170 van 170 seats bezet).

| Instelling | Stand |
|---|---|
| `two_factor_requirement_enabled` | **true** — de CRITICAL uit mei is echt opgelost |
| `default_repository_permission` | `none` — goed |
| `members_can_create_repositories` | **true** — dit is de openstaande HIGH |
| `advanced_security_enabled_for_new_repositories` | false |
| `secret_scanning_enabled_for_new_repositories` | **false** |
| `secret_scanning_push_protection_enabled_for_new_repositories` | **false** |
| `dependabot_alerts_enabled_for_new_repositories` | **false** |

**Publieke repo's: gratis.** Bewezen in de eigen organisatie — `INBOmd` is publiek en heeft
`secret_scanning: enabled` én `secret_scanning_push_protection: enabled`, terwijl de org op
Team zit en `advanced_security_enabled_for_new_repositories` op `false` staat. Er komt dus
geen licentie aan te pas. Het `security_and_analysis`-blok van een publieke repo bevat ook
geen `code_security`-sleutel; bij een privérepo (`florabank`) staat die er wél.

**Privérepo's: betaald, maar mogelijk al beschikbaar.** Secret Protection is sinds 2025 een
losse add-on en niet langer Enterprise-only, dus Team kan het bijkopen. Belangrijker: het
billing-endpoint van deze organisatie meldt dat er al capaciteit is.

```
GET /orgs/inbo/settings/billing/advanced-security?advanced_security_product=secret_protection
{"repositories":[], "total_count":0,
 "total_advanced_security_committers":0,
 "maximum_advanced_security_committers":47}
```

**47 committers aan capaciteit, nul in gebruik** — voor zowel `secret_protection` als
`code_security`. Dat wijst erop dat er al iets beschikbaar is dat ongebruikt blijft.

Van de 611 repo's die de check niet halen:

| | Aantal | Kan het? |
|---|---|---|
| Publiek | **301** | ja, gratis, vandaag aan te zetten |
| Privé | **310** | betaald — maar er lijkt capaciteit voor 47 committers te liggen |

> **Eerst verifiëren in Settings → Billing** wat die 47 precies is. De API geeft de capaciteit,
> niet de factuur. Gaat het om een bestaande post, dan is secret scanning op de privérepo's
> misschien al betaald en enkel nooit aangezet. Zo niet, dan is het een budgetbeslissing —
> de afrekening gaat per *active committer* per maand, niet per repo, dus het aantal van 310
> repo's zegt weinig over de kosten. Bepalend is hoeveel mensen er maandelijks in privérepo's
> committen; bij 170 bezette seats is 47 mogelijk te krap.

> **Losse actie, gratis en los van het bovenstaande:** de drie
> `*_for_new_repositories`-vlaggen staan uit. Dependabot draait nu wel op 584 repo's, maar
> **nieuwe repo's krijgen het niet automatisch**. Er zijn sinds de scan al 22 repo's
> bijgekomen. Die vlaggen aanzetten kost niets en voorkomt dat je dit werk over een jaar
> overdoet.

---

## 3. Impact per ingreep

Aantal repo's dat van gedrag verandert als je de instelling aanzet. "Actief" = push in de
laatste 12 maanden.

| Ingreep | Repo's | Publiek | Privé | Gearch. | Actief |
|---|---|---|---|---|---|
| Secret scanning | 611 | 301 | 310 | 39 | 385 |
| Immutable releases | 614 | 304 | 310 | 39 | 388 |
| CODEOWNERS-bestand | 608 | 302 | 306 | 39 | 383 |
| SECURITY.md (publiek) | 303 | 303 | 0 | 19 | 188 |
| Branch verwijderen na merge | 519 | 235 | 284 | 35 | 305 |
| Inactieve repo's archiveren | 267 | 150 | 117 | 2 | 76 |
| **Branch protection aan** | 471 | 211 | 260 | 23 | 289 |
| — force push blokkeren | 474 | 213 | 261 | 23 | 292 |
| — branch verwijderen blokkeren | 471 | 211 | 260 | 23 | 289 |
| — stale reviews verwerpen | 609 | 301 | 308 | 39 | 384 |
| — conversation resolution | 612 | 304 | 308 | 39 | 386 |
| — linear history | 614 | 304 | 310 | 39 | 388 |
| — ook voor admins | 599 | 292 | 307 | 39 | 376 |
| — status checks verplicht | 559 | 257 | 302 | 35 | 340 |
| — meerdere approvals | 613 | 303 | 310 | 39 | 387 |
| — CODEOWNERS-review | 610 | 302 | 308 | 39 | 385 |
| — signed commits | 614 | 304 | 310 | 39 | 388 |

### Waar het mensen raakt

**305 repo's zijn echt in gebruik** (push in de laatste 3 maanden, niet gearchiveerd).
Daarvan:

- **219 zonder branch protection** — dit is de groep die een ruleset merkt
- **303 zonder secret scanning** — waarvan 145 publiek
- 86 hebben al enige vorm van protection

De rest van de 617 is slapend: 220 repo's hadden al meer dan een jaar geen push, 178 zelfs
meer dan twee jaar. Daar verandert een ruleset niets aan de dagelijkse gang van zaken.

### Vier regels die je niet blind moet aanzetten

| Regel | Repo's | Wat er breekt |
|---|---|---|
| `requires_signed_commits` | 614 | Iedereen moet GPG/SSH-ondertekening instellen, CI-bots ook. Zonder voorbereiding kan niemand nog committen. |
| `requires_multiple_approvals` | 613 | Veel INBO-repo's hebben één auteur. Twee approvals eisen betekent dat er niets meer gemerged wordt. |
| `status_checks_required` | 559 | Repo's zonder CI kunnen niet meer mergen — er is dan immers geen check die kan slagen. |
| `requires_codeowners_review` | 610 | **608 repo's hebben geen CODEOWNERS.** Review eisen van een eigenaar die niet gedefinieerd is, blokkeert elke PR. |

Die laatste is de gemeenste: `requires_codeowners_review` en `has_codeowners_file` zijn
gekoppeld. De volgorde is dwingend — eerst het bestand, dan pas de eis.

### Zes regels die veilig zijn

`protection_enabled`, `disallows_force_push`, `deletion_disabled`, `dismisses_stale_reviews`,
`requires_conversation_resolution`, `requires_linear_history`.

Samen **3.263 findings**, en geen van de zes blokkeert normaal werk. Linear history dwingt
wel rebase/squash af in plaats van merge commits — de moeite om even te melden, maar het legt
niemand stil.

---

## 4. Wat ongemeten is

- **22 repo's zijn na de scan aangemaakt** en zitten in geen enkel cijfer hierboven. Onder
  andere `inbo-aws-dam-terraform`, `inbo-cms`, `inbo-aws-rattenapp-fotosync-terraform`,
  `inbo-aws-guardduty-terraform`, `agent-skills`. Met `*_for_new_repositories` op `false`
  hebben die vrijwel zeker geen enkele beveiligingsinstelling.
- **De GitHub-scan staat stil sinds 12 juli.** De vastgelopen taken staan inmiddels op
  `failed` en `cancelled`, maar er is nog geen nieuwe completed scan.
- **De Actions-checks draaien niet meer.** Waar het mei-document nog unpinned actions (356),
  template-injection (180) en excessive permissions (162) telde, is er nu één samengestelde
  `githubactions_workflow_security_scan` met 616 PASS. Dat ~880 findings verdwijnen bij een
  checkset-wijziging is geen bewijs van hardening.

---

## 5. Voorgestelde volgorde

| # | Actie | Effect | Kost |
|---|---|---|---|
| 1 | `*_for_new_repositories`-vlaggen aanzetten | voorkomt dat de achterstand teruggroeit | niets |
| 2 | Repo-creatie beperken tot owners | 1 HIGH | raakt 170 leden — governance-afspraak nodig |
| 3 | Secret scanning op de 301 publieke repo's | 301 van 611 | niets — bewezen gratis |
| 4 | Ruleset-test op één repo | bepaalt of §1.2 klopt | half uur |
| 5 | Zes veilige regels, op de ~305 actieve repo's | tot 3.263 findings | laag |
| 6 | 265 inactieve repo's archiveren | 267 findings + read-only | overleg met eigenaars |
| 7 | SECURITY.md in 303 publieke repo's | 303 findings | te automatiseren |
| 8 | Uitzoeken wat de 47 Secret Protection-seats zijn, dan privérepo's aanzetten | 310 privérepo's | mogelijk al betaald |
| 9 | CODEOWNERS uitrollen, daarna pas de review-eis | 610 + 608 | grootste inspanning |
| 10 | Signed commits als apart traject | 614 | organisatiebreed |

Stappen 1 tot 4 kunnen deze week en kosten samen nagenoeg niets.
