"""attacks.py - ataki na klucze RSA + odtwarzanie klucza prywatnego.

  - NWD parami (gcd_pairs, break_keys)        -> G2, O(n^2)
  - batch GCD (batch_gcd, break_batch_gcd)    -> G2, ~O(n log n)
  - Fermat (fermat_factor, break_fermat)      -> FERMAT (p i q blisko siebie)
  - przeszukanie ziaren (atak_ziarna)         -> G1, G3

Etap 2: atak NWD parami + odtwarzanie klucza prywatnego.

Atak dziala na WLASNYCH kluczach testowych wygenerowanych slabym generatorem
(G2 - mala pula liczb pierwszych). Jesli dwa moduly maja wspolna liczbe
pierwsza p, to NWD(N1, N2) = p i oba klucze da sie rozlozyc.
"""
from math import gcd, isqrt, prod
from itertools import combinations
from keygen import generuj_klucz

def atak_ziarna(n, nazwa, bity, ziarna):
    """Szuka ziarna, które generuje klucz o module n.
    ziarna: iterowalny zakres ziaren do sprawdzenia (np. range(0, 65536)).
    Zwraca (ziarno, p, q) albo None, jeśli nie znaleziono."""
    for s in ziarna:
        klucz = generuj_klucz(nazwa, bity, ziarno=s)
        if klucz["n"] == n:
            return s, klucz["p"], klucz["q"]
    return None

def gcd_pairs(moduli):
    """Dla kazdej pary modulow liczy NWD.

    Zwraca liste krotek (i, j, p), gdzie p = NWD(N_i, N_j) > 1.
    Pary z p == N (identyczne moduly) pomijamy - to nie daje rozkladu.
    """
    found = []
    for i, j in combinations(range(len(moduli)), 2):
        p = gcd(moduli[i], moduli[j])
        if 1 < p < moduli[i] and p < moduli[j]:
            found.append((i, j, p))
    return found


def recover_private_key(n, e, p):
    """Majac N, e i jeden czynnik p, odtwarza p, q, phi(N) oraz d."""
    if n % p != 0:
        raise ValueError("p nie dzieli N")
    q = n // p
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)  # odwrotnosc e modulo phi(N)
    return p, q, d


def break_keys(moduli, e=65537):
    """Lamie wszystkie klucze, ktore maja wspolny czynnik z innym kluczem.

    Zwraca slownik {indeks_klucza: (p, q, d)}.
    """
    broken = {}
    for i, j, p in gcd_pairs(moduli):
        for idx in (i, j):
            if idx not in broken:
                broken[idx] = recover_private_key(moduli[idx], e, p)
    return broken


# ---------------------------------------------------------------------------
# Batch GCD (Bernstein; uzyte przez Heninger i in. 2012) - slabosc G2
# ---------------------------------------------------------------------------

def product_tree(moduli):
    """Drzewo iloczynow: poziom 0 to moduly, ostatni poziom to ich iloczyn."""
    tree = [list(moduli)]
    while len(tree[-1]) > 1:
        level = tree[-1]
        tree.append([prod(level[i:i + 2]) for i in range(0, len(level), 2)])
    return tree


def batch_gcd(moduli):
    """Zwraca liste g_i = NWD(N_i, iloczyn wszystkich pozostalych N_j).

    Zlozonosc ~ O(n log n) mnozen duzych liczb zamiast O(n^2) NWD.
    """
    if len(moduli) < 2:
        return [1] * len(moduli)
    tree = product_tree(moduli)
    rems = tree.pop()
    while tree:
        level = tree.pop()
        rems = [rems[i // 2] % (n * n) for i, n in enumerate(level)]
    return [gcd(r // n, n) for r, n in zip(rems, moduli)]


def break_batch_gcd(moduli, e=65537):
    """Lamie klucze, dla ktorych batch GCD dal nietrywialny dzielnik.

    Zwraca slownik {indeks_klucza: (p, q, d)}, tak jak break_keys.
    """
    broken = {}
    for idx, (n, g) in enumerate(zip(moduli, batch_gcd(moduli))):
        if g == n:
            # oba czynniki N wystepuja w innych kluczach -> NWD z iloczynem
            # "pozera" caly modul; dla tego klucza wracamy do NWD z kazdym innym
            g = next((h for h in (gcd(n, m) for j, m in enumerate(moduli) if j != idx)
                      if 1 < h < n), 1)
        if 1 < g < n:
            broken[idx] = recover_private_key(n, e, g)
    return broken


# ---------------------------------------------------------------------------
# Faktoryzacja Fermata - slabosc generatora FERMAT
# ---------------------------------------------------------------------------

def fermat_factor(n, max_iter=100_000):
    """Szuka a, b takich, ze N = a^2 - b^2 = (a - b)(a + b).

    Dziala szybko tylko gdy |p - q| jest male (rzedu N^(1/4)).
    Zwraca czynnik p albo None, gdy limit iteracji sie wyczerpal.
    """
    if n % 2 == 0:
        return 2
    a = isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_iter):
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2:
            return a - b
        a += 1
    return None


def break_fermat(moduli, e=65537, max_iter=100_000):
    """Lamie klucze, ktore faktoryzacja Fermata rozklada w max_iter krokach.

    Zwraca slownik {indeks_klucza: (p, q, d)}, tak jak break_keys.
    """
    broken = {}
    for idx, n in enumerate(moduli):
        p = fermat_factor(n, max_iter)
        if p and 1 < p < n:
            broken[idx] = recover_private_key(n, e, p)
    return broken


def check_key(n, e, d, message=42):
    """Sprawdza, czy odzyskany klucz dziala: szyfruje kluczem publicznym,
    odszyfrowuje odzyskanym d."""
    c = pow(message, e, n)
    return pow(c, d, n) == message


# ---------------------------------------------------------------------------
# Przyklad na malych liczbach (do prezentacji na etapie 2)
# ---------------------------------------------------------------------------
if __name__ == "__main__": 
    klucz = generuj_klucz("G1", 512, ziarno=123)
    print("szukam ziarna dla N =", klucz["n"])
    wynik = atak_ziarna(klucz["n"], "G1", 512, range(0, 65536))
    print("znaleziono:", wynik)

"""
if __name__ == "__main__":
    e = 65537
    # N1 = p*q1, N2 = p*q2, N3 = zupelnie inne liczby pierwsze
    p, q1, q2 = 10007, 10009, 10037
    r, s = 10069, 10079
    moduli = [p * q1, p * q2, r * s]

    print("Moduly:", moduli)
    print("Wspolne czynniki (i, j, NWD):", gcd_pairs(moduli))

    for idx, (pp, qq, d) in break_keys(moduli, e).items():
        n = moduli[idx]
        print(f"Klucz {idx}: N={n} = {pp} * {qq}, d={d}, "
              f"dziala: {check_key(n, e, d)}")

    # klucz nr 2 nie ma wspolnego czynnika - atak go nie zlamie
    print("Klucz 2 zlamany?", 2 in break_keys(moduli, e))
    """