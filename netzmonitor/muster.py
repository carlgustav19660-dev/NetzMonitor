"""Erkennt regelmäßige Kontakte („telefoniert nach Hause“) aus aktiven Minuten."""
from statistics import median

MIN_KONTAKTE = 5


def kontakte(minuten):
    """Fasst aufeinanderfolgende aktive Minuten zu Kontakten zusammen; liefert Startminuten."""
    starts = []
    vorher = None
    for m in minuten:
        if vorher is None or m - vorher > 1:
            starts.append(m)
        vorher = m
    return starts


def analysiere(minuten):
    """minuten: aufsteigend sortierte, eindeutige Minuten mit Aktivität.

    art: dauerhaft | regelmaessig | gelegentlich | einmalig
    """
    erg = {"art": "einmalig", "aktive_minuten": len(minuten), "kontakte": 0,
           "intervall_min": None, "regelmaessigkeit": 0.0}
    if not minuten:
        return erg
    starts = kontakte(minuten)
    erg["kontakte"] = len(starts)
    spanne = minuten[-1] - minuten[0] + 1

    if spanne >= 30 and len(minuten) / spanne >= 0.6:
        erg["art"] = "dauerhaft"
        return erg

    if len(starts) >= MIN_KONTAKTE:
        abstaende = [b - a for a, b in zip(starts, starts[1:])]
        med = median(abstaende)
        if med >= 2:
            toleranz = max(1.0, 0.15 * med)
            direkt = [a for a in abstaende if abs(a - med) <= toleranz]
            treffer = len(direkt)
            if med >= 10:
                # ausgelassene Kontakte (2×, 3× Intervall) gelten auch als Treffer
                for a in abstaende:
                    k = round(a / med)
                    if k >= 2 and abs(a - k * med) <= toleranz:
                        treffer += 1
            quote = treffer / len(abstaende)
            erg["regelmaessigkeit"] = round(quote, 2)
            if quote >= 0.75 and len(direkt) / len(abstaende) >= 0.5:
                erg["art"] = "regelmaessig"
                erg["intervall_min"] = round(sum(direkt) / len(direkt), 1)
                return erg

    erg["art"] = "gelegentlich" if len(starts) > 1 else "einmalig"
    return erg
