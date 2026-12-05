#!/usr/bin/env python3
"""
verif_p256.py — Vérifie si la chaîne de certificats d'un site dépend d'une
autorité de certification (AC) dont la clé est ECDSA P-256.

Contexte : Google a annoncé qu'à partir du 15 mars 2027, Chrome compte cesser
de faire confiance aux clés d'AC ECDSA P-256 (secp256r1).
https://blog.google/security/keeping-https-connections-safe-in-chrome/

Verdicts :
  concerne      au moins une AC de la chaîne (intermédiaire ou racine) a une clé P-256
  feuille_p256  seules les clés du serveur (certificat feuille) sont P-256 :
                pas bloquant, mais Google recommande d'en changer
  ok            aucune clé P-256 dans la chaîne
  erreur        connexion ou poignée de main TLS impossible

Usage :
  python verif_p256.py exemple.com autre.ca:8443
  python verif_p256.py -f domains.txt --merge data/results.json
  python verif_p256.py --issue-body corps.md --merge data/results.json --comment commentaire.md

Dépendance : cryptography (pip install cryptography). Python 3.13+ recommandé
(get_verified_chain) ; une version plus ancienne se rabat sur `openssl s_client`.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import hashlib
import json
import re
import socket
import ssl
import subprocess
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

DATE_LIMITE = "2027-03-15"
SOURCE = "https://blog.google/security/keeping-https-connections-safe-in-chrome/"

# Nom d'hôte DNS public (avec au moins un point), port facultatif. Pas d'IP, pas de localhost.
HOTE_RE = re.compile(
    r"^(?=.{4,253}(?::\d{1,5})?$)"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?::(?P<port>\d{1,5}))?$"
)


# --------------------------------------------------------------------------- utilitaires

def normaliser(cible: str) -> str | None:
    """Nettoie une saisie (URL, espaces, majuscules) et renvoie 'hote' ou 'hote:port'."""
    s = cible.strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)  # schéma
    s = s.split("/")[0].split("?")[0].split("#")[0]
    s = s.split("@")[-1]
    s = s.rstrip(".")
    if s.endswith(":443"):
        s = s[:-4]
    m = HOTE_RE.match(s)
    if not m:
        return None
    if m.group("port") and not (1 <= int(m.group("port")) <= 65535):
        return None
    return s


def separer(cible: str) -> tuple[str, int]:
    if ":" in cible:
        h, p = cible.rsplit(":", 1)
        return h, int(p)
    return cible, 443


def nom_court(nom: x509.Name) -> str:
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATIONAL_UNIT_NAME, NameOID.ORGANIZATION_NAME):
        attrs = nom.get_attributes_for_oid(oid)
        if attrs:
            return str(attrs[0].value)
    return nom.rfc4514_string() or "(sans nom)"


def decrire_cle(cert: x509.Certificate) -> tuple[str, bool]:
    """Renvoie (description lisible, est_p256)."""
    cle = cert.public_key()
    if isinstance(cle, ec.EllipticCurvePublicKey):
        courbe = cle.curve.name  # secp256r1, secp384r1, secp521r1
        lisible = {"secp256r1": "ECDSA P-256", "secp384r1": "ECDSA P-384",
                   "secp521r1": "ECDSA P-521"}.get(courbe, f"ECDSA {courbe}")
        return lisible, courbe == "secp256r1"
    if isinstance(cle, rsa.RSAPublicKey):
        return f"RSA {cle.key_size}", False
    if isinstance(cle, ed25519.Ed25519PublicKey):
        return "Ed25519", False
    if isinstance(cle, ed448.Ed448PublicKey):
        return "Ed448", False
    if isinstance(cle, dsa.DSAPublicKey):
        return f"DSA {cle.key_size}", False
    return type(cle).__name__, False


def est_auto_signe(cert: x509.Certificate) -> bool:
    if cert.subject != cert.issuer:
        return False
    try:
        cert.verify_directly_issued_by(cert)
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------- récupération de la chaîne

def chaine_python(hote: str, port: int, contexte: ssl.SSLContext, timeout: float) -> tuple[list[bytes], bool]:
    """Chaîne via le module ssl (Python 3.13+). Renvoie (DER, verifiee)."""
    with socket.create_connection((hote, port), timeout=timeout) as brut:
        with contexte.wrap_socket(brut, server_hostname=hote) as tls:
            if contexte.verify_mode == ssl.CERT_REQUIRED:
                return tls.get_verified_chain(), True
            return tls.get_unverified_chain(), False


def chaine_openssl(hote: str, port: int, timeout: float) -> list[bytes]:
    """Repli pour Python < 3.13 : chaîne présentée par le serveur, via openssl s_client."""
    sortie = subprocess.run(
        ["openssl", "s_client", "-connect", f"{hote}:{port}", "-servername", hote, "-showcerts"],
        input=b"", capture_output=True, timeout=timeout + 5,
    ).stdout.decode("latin-1")
    pems = re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", sortie, re.S)
    return [x509.load_pem_x509_certificate(p.encode()).public_bytes(Encoding.DER) for p in pems]


def charger_racines(cafile: str | None) -> list[x509.Certificate]:
    ctx = ssl.create_default_context(cafile=cafile)
    racines = []
    for der in ctx.get_ca_certs(binary_form=True):
        try:
            racines.append(x509.load_der_x509_certificate(der))
        except Exception:
            pass
    return racines


def completer_racine(chaine: list[x509.Certificate], racines: list[x509.Certificate]) -> bool:
    """Ajoute la racine de confiance si le serveur ne l'a pas envoyée. Renvoie True si ajoutée."""
    if not chaine or est_auto_signe(chaine[-1]):
        return False
    dernier = chaine[-1]
    for r in racines:
        if r.subject == dernier.issuer:
            try:
                dernier.verify_directly_issued_by(r)
            except Exception:
                continue
            chaine.append(r)
            return True
    return False


# --------------------------------------------------------------------------- analyse

def analyser(cible: str, timeout: float = 10.0, cafile: str | None = None,
             racines: list[x509.Certificate] | None = None) -> dict:
    hote, port = separer(cible)
    res: dict = {
        "site": cible,
        "analyse_le": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "verdict": "erreur",
        "chaine_verifiee": False,
        "chaine": [],
        "message": "",
    }
    a_api = hasattr(ssl.SSLSocket, "get_verified_chain")
    ders: list[bytes] = []
    try:
        if a_api:
            try:
                ders, res["chaine_verifiee"] = chaine_python(
                    hote, port, ssl.create_default_context(cafile=cafile), timeout)
            except ssl.SSLCertVerificationError as e:
                res["message"] = f"Chaîne non validée par le magasin de confiance : {e.verify_message}"
                ctx = ssl.create_default_context(cafile=cafile)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ders, _ = chaine_python(hote, port, ctx, timeout)
        else:
            ders = chaine_openssl(hote, port, timeout)
    except (OSError, ssl.SSLError, subprocess.SubprocessError) as e:
        res["message"] = f"Connexion impossible : {e.__class__.__name__}: {e}"
        return res

    if not ders:
        res["message"] = "Aucun certificat reçu."
        return res

    certs = [x509.load_der_x509_certificate(d) for d in ders]
    racine_ajoutee = False
    if racines is None:
        racines = charger_racines(cafile)
    racine_ajoutee = completer_racine(certs, racines)

    ca_p256 = False
    feuille_p256 = False
    for i, c in enumerate(certs):
        cle, p256 = decrire_cle(c)
        if i == 0:
            role = "feuille"
        elif est_auto_signe(c):
            role = "racine"
        else:
            role = "intermédiaire"
        if i == 0:
            feuille_p256 = p256
        elif p256:
            ca_p256 = True
        res["chaine"].append({
            "role": role,
            "sujet": nom_court(c.subject),
            "emetteur": nom_court(c.issuer),
            "cle": cle,
            "p256": p256,
            "expire": c.not_valid_after_utc.date().isoformat(),
            "sha256": hashlib.sha256(c.public_bytes(Encoding.DER)).hexdigest(),
            "ajoute_du_magasin": racine_ajoutee and i == len(certs) - 1,
        })

    if ca_p256:
        res["verdict"] = "concerne"
        noms = [m["sujet"] for m in res["chaine"][1:] if m["p256"]]
        res["message"] = (f"AC à clé P-256 dans la chaîne : {', '.join(noms)}. "
                          f"Un nouveau certificat sera requis avant le {DATE_LIMITE}.")
    elif feuille_p256:
        res["verdict"] = "feuille_p256"
        res["message"] = ("Aucune AC P-256, mais la clé du serveur est P-256 : "
                          "Google recommande d'en changer (non bloquant).")
    else:
        res["verdict"] = "ok"
        res["message"] = res["message"] or "Aucune clé P-256 dans la chaîne."
    return res


# --------------------------------------------------------------------------- entrées / sorties

ICONES = {"concerne": "🔴", "feuille_p256": "🟡", "ok": "🟢", "erreur": "⚪"}
LIBELLES = {"concerne": "CONCERNÉ", "feuille_p256": "À SURVEILLER", "ok": "OK", "erreur": "ERREUR"}


def lire_corps_issue(chemin: str) -> list[str]:
    """Extrait les domaines du champ « Site(s) à vérifier » d'un formulaire d'issue."""
    texte = Path(chemin).read_text(encoding="utf-8")
    m = re.search(r"###[^\n]*\n(.*?)(?=\n###|\Z)", texte, re.S)
    bloc = m.group(1) if m else texte
    return [l for l in re.split(r"[\s,;]+", bloc) if l and l != "_No" and not l.startswith("_")]


def fusionner(chemin: str, resultats: list[dict]) -> None:
    p = Path(chemin)
    data = {"source": SOURCE, "date_limite": DATE_LIMITE, "sites": {}}
    if p.exists():
        try:
            data.update(json.loads(p.read_text(encoding="utf-8")))
        except json.JSONDecodeError:
            pass
    for r in resultats:
        data["sites"][r["site"]] = r
    data["mis_a_jour"] = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
    data["sites"] = dict(sorted(data["sites"].items()))
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def commentaire_markdown(resultats: list[dict], rejetes: list[str], url_page: str | None) -> str:
    lignes = [f"## Vérification ECDSA P-256 (échéance Chrome : {DATE_LIMITE})", ""]
    for r in resultats:
        lignes.append(f"### {ICONES[r['verdict']]} `{r['site']}` — {LIBELLES[r['verdict']]}")
        lignes.append(r["message"])
        if r["chaine"]:
            lignes += ["", "| Rôle | Certificat | Clé | Expire |", "|---|---|---|---|"]
            for c in r["chaine"]:
                cle = f"**{c['cle']}** ⚠️" if c["p256"] and c["role"] != "feuille" else c["cle"]
                lignes.append(f"| {c['role']} | {c['sujet']} | {cle} | {c['expire']} |")
        lignes.append("")
    if rejetes:
        lignes.append("Entrées ignorées (nom d'hôte invalide) : " + ", ".join(f"`{x}`" for x in rejetes[:20]))
        lignes.append("")
    if url_page:
        lignes.append(f"Résultats publiés sur la page : {url_page}")
    lignes.append(f"\nSource : {SOURCE}")
    return "\n".join(lignes)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Vérifie l'exposition d'un site à la fin de confiance ECDSA P-256 dans Chrome.")
    ap.add_argument("sites", nargs="*", help="noms d'hôte (port facultatif : exemple.com:8443)")
    ap.add_argument("-f", "--fichier", help="fichier de domaines, un par ligne (# pour commenter)")
    ap.add_argument("--issue-body", help="fichier contenant le corps d'une issue (formulaire)")
    ap.add_argument("--rescanner", help="réanalyser tous les sites d'un results.json existant")
    ap.add_argument("--merge", help="fusionner les résultats dans ce fichier JSON")
    ap.add_argument("--comment", help="écrire un commentaire Markdown dans ce fichier")
    ap.add_argument("--url-page", help="URL de la page publique, ajoutée au commentaire")
    ap.add_argument("--json", action="store_true", help="afficher les résultats bruts en JSON")
    ap.add_argument("--cafile", help="magasin de confiance PEM à utiliser au lieu de celui du système")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--max", type=int, default=200, help="nombre maximal de sites par exécution")
    ap.add_argument("--strict", action="store_true", help="code de sortie 1 si un site est concerné (pour CI)")
    a = ap.parse_args(argv)

    brut: list[str] = list(a.sites)
    if a.fichier:
        for l in Path(a.fichier).read_text(encoding="utf-8").splitlines():
            l = l.split("#")[0].strip()
            if l:
                brut.append(l)
    if a.issue_body:
        brut += lire_corps_issue(a.issue_body)
    if a.rescanner and Path(a.rescanner).exists():
        brut += list(json.loads(Path(a.rescanner).read_text(encoding="utf-8")).get("sites", {}))

    cibles, rejetes = [], []
    for b in brut:
        n = normaliser(b)
        if n and n not in cibles:
            cibles.append(n)
        elif not n:
            rejetes.append(b)
    cibles = cibles[: a.max]

    if not cibles:
        print("Aucun nom d'hôte valide.", file=sys.stderr)
        if a.comment:
            Path(a.comment).write_text(commentaire_markdown([], rejetes, a.url_page), encoding="utf-8")
        return 2

    racines = charger_racines(a.cafile)
    with cf.ThreadPoolExecutor(max_workers=min(16, len(cibles))) as ex:
        resultats = list(ex.map(lambda c: analyser(c, a.timeout, a.cafile, racines), cibles))

    if a.json:
        print(json.dumps(resultats, ensure_ascii=False, indent=2))
    else:
        for r in resultats:
            print(f"{ICONES[r['verdict']]} {LIBELLES[r['verdict']]:<13} {r['site']}")
            for c in r["chaine"]:
                marque = "  ⚠ P-256" if c["p256"] else ""
                print(f"      {c['role']:<14} {c['cle']:<12} {c['sujet']}{marque}")
            if r["message"]:
                print(f"      → {r['message']}")
    if rejetes:
        print("Ignorés (invalides) : " + ", ".join(rejetes), file=sys.stderr)

    if a.merge:
        fusionner(a.merge, resultats)
    if a.comment:
        Path(a.comment).write_text(commentaire_markdown(resultats, rejetes, a.url_page), encoding="utf-8")

    if a.strict and any(r["verdict"] == "concerne" for r in resultats):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
