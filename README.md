# Excellence Académique — site + backend (v1)

Contenu : site public, inscriptions enregistrées en base PostgreSQL (numéro de dossier, statut « En attente »),
espace administrateur sur `/admin.html` (liste, changement de statut, export CSV).

## Variables d'environnement
- DATABASE_URL : fournie par Render (render.yaml)
- SESSION_SECRET : générée automatiquement par Render
- ADMIN_PASSWORD : à choisir (long et unique), à saisir dans Render

## Déploiement sur Render
1. Déposer ce dossier dans un dépôt GitHub (sans node_modules).
2. Render : New > Blueprint > choisir le dépôt (render.yaml crée le site et la base).
3. Saisir ADMIN_PASSWORD quand Render le demande.
