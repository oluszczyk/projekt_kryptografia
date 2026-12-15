"""Testy poprawnosci ataku NWD (uruchom: pytest -v)."""
import shutil
import subprocess

import pytest
from Crypto.PublicKey import RSA
from Crypto.Util.number import getPrime

from attacks import (batch_gcd, break_batch_gcd, break_fermat, break_keys,
                     check_key, fermat_factor, gcd_pairs)
from generators import stworz_pule
from keygen import generuj_klucz
from pem_utils import break_dir

E = 65537


def make_moduli(bits=512):
    """Trzy klucze testowe: pierwsze dwa maja wspolne p, trzeci jest niezalezny."""
    while True:
        p, q1, q2, r, s = (getPrime(bits) for _ in range(5))
        if len({p, q1, q2, r, s}) == 5:
            break
    return [p * q1, p * q2, r * s], p


def test_finds_shared_prime():
    moduli, p = make_moduli()
    assert gcd_pairs(moduli) == [(0, 1, p)]


def test_breaks_only_keys_with_shared_prime():
    moduli, _ = make_moduli()
    broken = break_keys(moduli, E)
    assert set(broken) == {0, 1}


def test_recovered_key_decrypts():
    moduli, _ = make_moduli()
    for idx, (p, q, d) in break_keys(moduli, E).items():
        assert p * q == moduli[idx]
        assert check_key(moduli[idx], E, d)


def test_no_shared_primes_nothing_broken():
    # klucze z "dobrego" generatora: brak wspolnych czynnikow
    moduli = [getPrime(256) * getPrime(256) for _ in range(5)]
    assert break_keys(moduli, E) == {}


@pytest.mark.skipif(shutil.which("openssl") is None, reason="brak OpenSSL")
def test_openssl_accepts_recovered_key(tmp_path):
    moduli, _ = make_moduli()
    pub_dir, out_dir = tmp_path / "pub", tmp_path / "out"
    pub_dir.mkdir()
    for i, n in enumerate(moduli):
        (pub_dir / f"key{i}.pem").write_bytes(RSA.construct((n, E)).export_key("PEM"))

    assert break_dir(pub_dir, out_dir) == 2

    for f in out_dir.glob("*_priv.pem"):
        res = subprocess.run(["openssl", "rsa", "-in", str(f), "-check", "-noout"],
                             capture_output=True, text=True)
        assert "RSA key ok" in res.stdout, res.stderr


# ---------------------------------------------------------------------------
# Batch GCD
# ---------------------------------------------------------------------------

def _poprawne(moduli, broken):
    """Kazdy odzyskany klucz: p * q == N i d odszyfrowuje wiadomosc."""
    return all(p * q == moduli[i] and check_key(moduli[i], E, d)
               for i, (p, q, d) in broken.items())


def test_batch_gcd_finds_shared_prime():
    moduli, p = make_moduli()
    assert batch_gcd(moduli) == [p, p, 1]


def test_batch_gcd_same_result_as_pairwise_on_g2():
    pula = stworz_pule(256, 10)
    moduli = [generuj_klucz("G2", 512, pula=pula)["n"] for _ in range(10)]
    broken_pairwise = break_keys(moduli)
    broken_batch = break_batch_gcd(moduli)
    assert broken_batch  # przy puli 10 i 10 kluczach praktycznie pewne
    assert set(broken_batch) == set(broken_pairwise)
    assert _poprawne(moduli, broken_batch)


def test_batch_gcd_no_shared_primes_nothing_broken():
    moduli = [getPrime(256) * getPrime(256) for _ in range(5)]
    assert break_batch_gcd(moduli) == {}


# ---------------------------------------------------------------------------
# Fermat
# ---------------------------------------------------------------------------

def test_fermat_breaks_fermat_generator():
    moduli = [generuj_klucz("FERMAT", 512)["n"] for _ in range(3)]
    broken = break_fermat(moduli)
    assert set(broken) == {0, 1, 2}
    assert _poprawne(moduli, broken)


def test_fermat_fails_on_random_primes():
    n = getPrime(256) * getPrime(256)
    assert fermat_factor(n, max_iter=1000) is None
    assert break_fermat([n], max_iter=1000) == {}

