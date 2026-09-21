#!/usr/bin/env python3
"""Exporteert mutelist.yaml naar een vorm die Prowler accepteert.

Waarom dit bestaat
------------------
`mutelist.yaml` is de bron van waarheid en bevat één INBO-eigen veld dat Prowler niet
kent: `Expiration_Date`. Prowler's schema staat geen onbekende velden toe en antwoordt met

    HTTP 400 - Invalid Mutelist configuration:
    Additional properties are not allowed ('Expiration_Date' was unexpected)

Dit script strijkt dat glad: het haalt `Expiration_Date` eruit en laat de rest staan.
`Description` blijft wél behouden - dat veld accepteert Prowler (empirisch geverifieerd
op 2026-09-21) en het is de enige plek waar in de Prowler-UI te zien is waarom iets
gemute is.

Gebruik
-------
    ./venv/bin/python export_mutelist.py                 # schrijft mutelist-prowler.yaml
    ./venv/bin/python export_mutelist.py --stdout        # naar stdout, om te plakken in de UI
    ./venv/bin/python export_mutelist.py --check         # alleen valideren, schrijft niets
    ./venv/bin/python export_mutelist.py --minimal       # ook zonder Description
    ./venv/bin/python export_mutelist.py --no-wrapper    # zonder de 'Mutelist:'-sleutel

De UI en de API verwachten mogelijk een andere nesting: de API slaat op als
{"Mutelist": {"Accounts": ...}}. Wikkelt de UI je invoer zelf in "Mutelist", dan
levert plakken van een bestand dat die sleutel al heeft een dubbele nesting op en
antwoordt de API met Bad Request. --no-wrapper geeft de variant zonder.

`Description` wordt door de API aanvaard (PATCH gaf HTTP 200). Weigert de UI hem toch,
gebruik dan `--minimal`: dat levert exact de vorm die Prowler op 2026-09-21 opsloeg.

Uploaden gebeurt bewust handmatig: de mutelist is een gedeelde resource die het
findings-beeld van iedereen beïnvloedt.
"""
import argparse, copy, datetime, sys
import yaml

LOKALE_VELDEN = ('Expiration_Date',)   # velden die Prowler niet kent
MINIMAAL_WEG = ('Expiration_Date', 'Description')   # --minimal: ook Description eruit


def strip_lokaal(ml, velden=LOKALE_VELDEN):
    out = copy.deepcopy(ml)
    verwijderd = []
    for acct, body in out['Mutelist']['Accounts'].items():
        for chk, spec in (body.get('Checks') or {}).items():
            for veld in velden:
                if veld in spec:
                    verwijderd.append((acct, chk, veld, spec.pop(veld)))
    return out, verwijderd


def vervallen(ml, vandaag=None):
    vandaag = vandaag or datetime.date.today()
    uit = []
    for acct, body in ml['Mutelist']['Accounts'].items():
        for chk, spec in (body.get('Checks') or {}).items():
            ed = spec.get('Expiration_Date')
            if not ed:
                continue
            dt = ed if isinstance(ed, datetime.date) else datetime.date.fromisoformat(str(ed))
            uit.append((acct, chk, dt, (dt - vandaag).days))
    return sorted(uit, key=lambda x: x[2])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('bron', nargs='?', default='mutelist.yaml')
    ap.add_argument('-o', '--output', default='mutelist-prowler.yaml')
    ap.add_argument('--stdout', action='store_true')
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--minimal', action='store_true',
                    help='strip ook Description; levert exact de vorm die Prowler nu opslaat')
    ap.add_argument('--no-wrapper', action='store_true',
                    help="laat de buitenste 'Mutelist:'-sleutel weg; begint bij 'Accounts:'")
    a = ap.parse_args()

    ml = yaml.safe_load(open(a.bron))
    schoon, verwijderd = strip_lokaal(ml, MINIMAAL_WEG if a.minimal else LOKALE_VELDEN)

    for acct, chk, dt, dagen in vervallen(ml):
        staat = 'VERVALLEN' if dagen < 0 else f'nog {dagen} d'
        print(f'  tijdelijke mute: {acct} / {chk} -> {dt} ({staat})', file=sys.stderr)
    if verwijderd:
        print(f'  {len(verwijderd)} lokaal veld(en) verwijderd voor Prowler', file=sys.stderr)

    if a.check:
        print('OK - bron is geldig; niets geschreven.', file=sys.stderr)
        return

    # width hoog houden: een afgebroken Description is geldig YAML maar nodeloos
    # lastig om te vergelijken en te plakken.
    doc = schoon['Mutelist'] if a.no_wrapper else schoon
    tekst = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True,
                           default_flow_style=False, width=10000)
    if a.stdout:
        sys.stdout.write(tekst)
    else:
        open(a.output, 'w').write(tekst)
        print(f'  geschreven naar {a.output}', file=sys.stderr)


if __name__ == '__main__':
    main()
