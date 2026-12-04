# Revue IA du diff depuis la dernière release

La revue se fait à la main, une fois par campagne, sur le diff entre la dernière
release et le commit de `FRACTUM_REF`. Elle complète les tests sans les
remplacer : un constat de la revue n'entre au rapport qu'après avoir été vérifié
dans le code, et devient un test s'il est confirmé.

## Préparer le diff

Depuis ce dépôt, avec un clone de fractum dans `fractum/` :

```sh
git -C fractum fetch --tags
git -C fractum diff v1.4.2 "$(head -n 1 FRACTUM_REF)" -- src recover.py Dockerfile bootstrap-linux.sh setup.py > revue.diff
```

Le diff couvre le code livré dans l'image et dans chaque archive de part. Les
tests, la documentation et les workflows en sont exclus.

## Le prompt

Le modèle reçoit le prompt ci-dessous, puis `FORMAT.md` et `revue.diff`.

```text
Tu relis un diff de Fractum, un outil hors ligne qui chiffre une archive ZIP en
AES-256-GCM et partage la clé par Shamir (bc-shamir, en C, via une extension
Python). FORMAT.md décrit le format ; il fait foi.

Cherche uniquement des défauts qui changent ce que l'outil garantit :
- une clé, une part ou du clair qui reste en mémoire, sur disque ou dans une
  sortie après la fin de la commande ;
- une donnée lue avant authentification qui influence le résultat ;
- un écart entre le code et FORMAT.md ;
- un chemin d'erreur qui laisse un fichier, écrase un fichier existant ou sort
  avec un autre code que celui prévu : 0 succès, 1 usage ou erreur système,
  2 parts insuffisantes ou invalides, 3 authentification refusée ;
- une entrée reçue (archive de part, share.txt, .enc) qui provoque autre chose
  qu'une erreur Fractum.

Pour chaque constat : le fichier et la ligne, l'entrée ou l'état qui le
déclenche, ce qui se passe, et ce qui devrait se passer. Pas de remarque de
style, pas de suggestion sans défaut. Si tu ne trouves rien, dis-le.
```

## Reporter au rapport

Dans la section « Revue IA » du rapport : le modèle et sa version exacte, les
deux bornes du diff, puis chaque constat avec son statut après vérification
(confirmé et test ajouté, ou écarté avec la raison).
