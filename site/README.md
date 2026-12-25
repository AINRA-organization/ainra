<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# site/, the public AINRA website

This folder holds the pages of ainra.org. They are plain HTML and CSS with a little JavaScript, and there is
**no framework.** One of the pages runs the real verifier in the browser.

## Build & serve

```sh
make site            # refresh the two derived downloads from canonical sources
make site SERVE=1    # also serves it at http://127.0.0.1:8088 (PORT=… to change)
```

The pages (`site/*.html`) are committed. `make site` puts the shared header and footer, the numbers from the record and the
news entries into them, makes the search index and the markdown copies, and packs the two **downloads**:
- `ainra-cli-v<version>.zip` ← packaged from **`apps/cli-node/`** (the real reference CLI).
- `AINRA_I_The_Standard.md` ← copied from **`docs/AINRA_I_The_Standard.md`** (the canonical Standard).

Both downloads are made from their source each time, so they aren't committed. The live site deploys through `bash tools/export-site.sh`, which runs `make site` and pushes `site/` to
a separate repository that the host deploys. Pushing this repository does not change the live site.
(`.github/workflows/pages.yml` can publish `site/` to GitHub Pages instead; it is not how ainra.org is served.)

## No requests to other sites

The pages load nothing from other sites: no CDN, no analytics and no outside scripts, and the fonts are in `site/fonts/`.
We ask visitors to verify things for themselves, so we shouldn't send their data to somebody else. There is one exception, a video on the docs page, which
loads from its host when the visitor presses play. The S7 lint scans these pages for commercial names of third parties.

## Honesty

`foundation.html` (`status.html` leads there) says what exists, and it has to agree with `make genesis-status`. Today that
means no key ceremony yet, no sealed production logs and no independent witnesses. If a page says something that isn't
true, that's a bug in the page.
