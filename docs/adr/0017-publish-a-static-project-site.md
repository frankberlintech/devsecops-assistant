# 0017. Publish a small static project site

- Status: Accepted
- Date: 2026-12-30

## Context

The repository is public, but a repository page is a poor way to show a project to someone who has two minutes: it starts with a file list. People who review this work, such as hiring managers and engineers, want to see what the tool does, how it is built and whether it can be trusted, without cloning anything.

A live chatbot on the web would be the most striking demo, but it needs a server, an AI key kept secret on that server, spending limits and protection against abuse. It also does not match how the tool is meant to be used: inside your own pipeline, reading your own reports.

## Decision

The project has a small static site in the `site/` folder, published with GitHub Pages by the workflow `.github/workflows/pages.yml`.

- **Plain files.** One HTML page and one stylesheet, written by hand. There is no build tool, no framework and no script.
- **Nothing from other sites.** The page loads no fonts, images, scripts or trackers from anywhere else. A Content Security Policy in the page says so, and a test checks it.
- **Real output only.** Every command output and example on the page is compared in a test with what the real tool prints, as the README is. If the tool changes, the tests fail until the page is updated.
- **Only the site folder is published.** The workflow uploads `site/` and nothing else from the repository.
- **A safe publishing workflow.** Every action is pinned to a full commit hash, the default permission is read-only, and checkout keeps no token. Only the deploy job gets write access, and only for `pages` and `id-token`. A test allows exactly that exception and nothing more.
- **No live demo for now.** The site shows recorded real output. A browser demo that reads the sample reports with no server may come later.

## Consequences

- Anyone can read the project's story in a minute, from a link they can put on a CV.
- The site is public. It must hold only things that are safe to publish, such as fictional demo data and no private contact details.
- Pages must be set to deploy from GitHub Actions in the repository settings. The address is `https://frankberlintech.github.io/devsecops-assistant/`. A custom domain can be added later with one setting and one DNS record.
- The Pages permission is the first write permission in any workflow of this project. Keeping it in its own job and guarding it with a test limits what a future mistake could do.
- The page text is kept short and plain on purpose, so it stays easy to check against the tool.
