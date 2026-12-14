# Changelog

## v0.3.5 - 2026-12-14

### Dépendances (`qlx v1.11.0`)

- Mise à jour de `github.com/noobmaisfier/qlx` et `github.com/noobmaisfier/qlx/pgxexec` de `v1.9.1` vers `v1.11.0` (`USING`/`NATURAL JOIN`, tableaux multidimensionnels, `CopyOut`, `SumNumeric`/`AvgNumeric`, codecs binaires d'extensions et correctifs `qlxvet`). Aucun symbole public d'authgo ne change.

## v0.3.4 - 2026-12-13

### Dépendances (`qlx v1.9.1`)

- Mise à jour de `github.com/noobmaisfier/qlx` et `github.com/noobmaisfier/qlx/pgxexec` de `v1.9.0` vers `v1.9.1` (correctifs de stabilité et cas limites dans le builder, le cache, `qt`, `pgxexec`, `qjson` et `qlxvet`). Aucun symbole public d'authgo ne change.

## v0.3.3 - 2026-12-13

### Dépendances & Requêtes (`qlx v1.9.0`)

- Mise à jour de `github.com/noobmaisfier/qlx` et `github.com/noobmaisfier/qlx/pgxexec` de `v1.8.0` vers `v1.9.0`.
- Régénération du package `db/` et du `schema.lock` (format d'empreinte v6 couvrant le graphe complet des types, domaines, enums et contraintes). Aucun symbole public d'authgo ne change.

## v0.3.2 - 2026-12-11

### Dépendances & Requêtes (`qlx v1.8.0`)

- Mise à jour de `github.com/noobmaisfier/qlx` et `github.com/noobmaisfier/qlx/pgxexec` de `v1.7.0` vers `v1.8.0`.
- Régénération du package `db/` et du `schema.lock` : passage au format d'empreinte v2 (les empreintes couvrent désormais aussi les contraintes PK/unique/FK/exclusion et leurs actions). Aucun symbole généré ne change.
- Aucune modification de l'API publique d'authgo.

## v0.3.1 - 2026-12-10

### Dépendances & Requêtes (`qlx v1.7.0`)

- Mise à jour de `github.com/noobmaisfier/qlx` et `github.com/noobmaisfier/qlx/pgxexec` de `v1.6.0` vers `v1.7.0`, et passage de `go` à `1.27.5` (correctifs stdlib CVE `GO-2026-7037`, `GO-2026-7038`, `GO-2026-7049`, `GO-2026-7052`).
- Régénération du package `db/` depuis `schema.lock` (ajout des méthodes `ReturningAll()`).
- Simplification des requêtes internes avec les nouveautés `qlx v1.7.0` :
  - `qlx.Cols` pour mutualiser `Select` et `Returning` sur les colonnes `userCols` (`auth_users`) et `sessionCols` (`auth_sessions`) sans dupliquer les listes de colonnes.
  - `qlx.SelectExists` et `pgxexec.Exists` (`(*Auth).exists`) pour `dbEmailTaken`, `dbMagicLinkRecent` et `qIsTrustedDevice`.
  - `pgxexec.ExecAffected` (`(*Auth).execAffected` / `execAffectedStmt`) pour les requêtes retournant un nombre de lignes affectées.

### CI / Release

- Ajout de `.github/workflows/ci.yml` : `gofmt`, `go build ./...`, `go build ./example`, `go vet`, `qlx check`, `qlxvet` (`targets=16,17,18,19`), `govulncheck`, tests d'intégration `-race` sur PostgreSQL 16–19, et build du client TypeScript (`client/`).
- Ajout de `.github/workflows/release.yml` : validation du tag et de la CI verte sur `origin/main` avant création de la GitHub Release et publication de `authgo-client-*.tgz`.
