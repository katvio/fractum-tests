# Campagne d'avant release

**Quand** avant chaque release de fractum, et sur chaque PR de ce dépôt.

**Durée** 8 min environ, dont près de 7 pour le fuzz à 20 000 exemples.

**Machine** Docker, deux CPU et 2 Go au plus par conteneur. Les trois parties
s'enchaînent.

## Déroulé

1. Mettre dans `FRACTUM_REF` le commit de fractum candidat à la release.
2. Lancer `campagne/run.sh`. Le script construit l'image de release depuis ce
   commit, puis l'image de tests de fractum par-dessus, puis l'image de la
   campagne. Il lance ensuite les trois parties et écrit
   `rapports/v<version>.md`.
3. Faire la revue IA du diff depuis la dernière release selon
   [revue-ia.md](revue-ia.md), et reporter le modèle et les constats dans le
   rapport.
4. Commiter le rapport. La release ne part que sur un rapport entièrement vert.

## Les trois parties

**Tests pytest** (`tests/`), dans l'image de tests de fractum, contre le code de
`/app/src` :

- `clean_room.py` réimplémente le format à partir de `FORMAT.md` seul.
  - AES-GCM et HKDF viennent de pycryptodome, alors que fractum utilise
    cryptography.
  - GF(2⁸), Lagrange, le digest de bc-shamir, BIP39 et share.txt sont écrits à
    la main.
  - `test_differentiel.py` fait passer chaque sortie de l'un par l'autre. Un
    désaccord signifie que `FORMAT.md` est faux, ou que l'un des deux codes se
    trompe.
- `test_balayages.py` inverse chaque bit d'un `.enc` et teste chaque troncature.
  Il essaie aussi chaque sous-ensemble de parts jusqu'à n = 7, et les limites de
  2 à 16 parts.
  - Le balayage de bits porte sur le vecteur publié et sur un `.enc` que fractum
    vient d'écrire. Un défaut partagé par l'écriture et la lecture n'apparaît
    que sur le second.
- `test_statistiques.py` fixe ses seuils avant tout tirage, avec une fausse
  alarme inférieure à 1e-4 par test.
  - Le χ² sur t − 1 parts est approché par Wilson–Hilferty.
  - Les tests NIST SP 800-22 portent sur 200 séquences de 2²⁰ bits, au seuil
    α = 0,01. Au plus 9 séquences peuvent échouer, et les valeurs p doivent être
    uniformes.
- `test_messages.py` cherche la clé et les parts dans tout ce que fractum
  affiche : hex, base64, octets bruts, et toute suite de trois mots d'une part.

**Fuzz** : les huit cibles de `tests/test_fuzz.py` de fractum, avec
`FRACTUM_FUZZ_EXAMPLES=20000`. La graine est fixe (`derandomize=True`) : un
échec se rejoue à l'identique.

**Pannes réelles** (`pannes.sh`), depuis l'hôte, contre l'image de release
elle-même :

- disque plein pendant `encrypt` et pendant `decrypt`, sur un volume tmpfs de
  quinze tailles réparties entre l'écriture du `.enc` et celle des archives. On
  attend le code 1, aucune trace d'erreur Python, et rien d'autre que les
  entrées sur le disque.
- `kill -9` pendant `decrypt` et pendant `encrypt`, sur un vrai disque, avec un
  fichier de 2 Gio.
- onze archives de part hostiles placées à côté de deux bonnes parts : chemins
  en `../`, chemins absolus, lien symbolique, bombe de compression, share.txt
  surdimensionné, archive tronquée, membre chiffré. Le déchiffrement doit
  aboutir, et chaque archive hostile doit être écartée et nommée.

## Lire un résultat

- Un test statistique rouge se relance une fois. S'il repasse au vert, c'est une
  fausse alarme, notée au rapport. S'il reste rouge, c'est un défaut.
- Toute autre partie rouge est un défaut. On ajoute d'abord dans fractum le test
  qui le voit, puis on corrige.
- Les lignes `note:` de `pannes.sh` décrivent un comportement constaté qui ne
  fait pas échouer la campagne. Elles sont reprises dans le rapport.

## Ce que la campagne a déjà vu

Avant la première campagne, trois défauts ont été réintroduits dans une copie
jetable de fractum, et chacun devait passer au rouge :

| Défaut réintroduit | Vu par |
|---|---|
| `random_key` rend une clé nulle | différentiel (clé nulle refusée), tests NIST, octets de `random_key` |
| l'en-tête JSON est écrit mais exclu de l'AAD | balayage de bits du `.enc` écrit par fractum, différentiel dans les deux sens |
| le `.part` n'est plus effacé après un échec | balayages (fichier restant après refus), disque plein de `pannes.sh` |

## Outils

Les versions exactes sont écrites dans chaque rapport.

| Outil | Version | Source |
|---|---|---|
| Python | celui de l'image de release | `python:3.15-slim` épinglé par empreinte dans le Dockerfile de fractum |
| pytest, hypothesis | ceux de `tests/requirements.txt` de fractum | image de tests de fractum |
| pycryptodome | 3.23.0 | `requirements.txt`, épinglé par empreinte, wheel seulement |
| Liste BIP39 anglaise | empreinte `2f5eed53…` | `bip39-english.txt`, vérifiée par `clean_room.wordlist` |
