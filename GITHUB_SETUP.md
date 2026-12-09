# GitHub setup

The local repository is configured with:

- default branch: `main`
- `user.name`: `kobe108`
- the requested local `user.email`

After Git is available, verify the local configuration:

```bash
git config --local --get user.name
git config --local --get user.email
```

After creating an empty GitHub repository, connect and push:

```bash
git remote add origin https://github.com/kobe108/-traceveil.git
git add .
git commit -m "feat: initial TraceVeil implementation"
git push -u origin main
```

If the remote already exists, use:

```bash
git remote set-url origin https://github.com/kobe108/-traceveil.git
```

Before pushing, confirm that generated build directories remain ignored:

```bash
git status --short
```

Do not add real HAR files, production cookies, access tokens, or personal data.
