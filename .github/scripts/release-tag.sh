#!/usr/bin/env bash
# Tags and releases the version in Cargo.toml at the exact commit the release workflow
# validated and cached, with the programs of $RELEASE_BINARIES and their checksums. The release is
# a draft, which nobody else sees, until every file is up and has the digest it has here. A run
# that ends before that leaves the draft, and the next one starts over with a draft of its own.
# Never moves or overwrites an existing release tag, and never touches a published release.
set -euo pipefail

: "${RELEASE_SHA:?set RELEASE_SHA to the validated commit}"
: "${RELEASE_BINARIES:?set RELEASE_BINARIES to the directory with the programs}"
if [[ "$(git rev-parse HEAD)" != "$RELEASE_SHA" ]]; then
  echo "Checkout does not match validated RELEASE_SHA" >&2
  exit 1
fi
VERSION=$(python3 .github/scripts/version.py current)
TAG="v$VERSION"

git fetch origin --tags
TAG_EXISTS=false
if git show-ref --verify --quiet "refs/tags/$TAG"; then
  TAG_EXISTS=true
  TAG_SHA=$(git rev-parse "$TAG^{commit}")
  if ! git merge-base --is-ancestor "$TAG_SHA" "$RELEASE_SHA"; then
    echo "Existing $TAG is not an ancestor of the validated commit" >&2
    exit 1
  fi
fi

# A failed API request must not pass for a missing release. Listing every page also
# finds drafts, and lets a run whose tag push succeeded finish the release.
RELEASES=$(gh api --paginate 'repos/{owner}/{repo}/releases?per_page=100' |
  jq -s --arg tag "$TAG" '[.[][] | select(.tag_name == $tag)]')
if jq -e 'any(.[]; .draft | not)' <<<"$RELEASES" >/dev/null; then
  if [[ "$TAG_EXISTS" != true ]]; then
    echo "Release $TAG exists without its tag; refusing to recreate it" >&2
    exit 1
  fi
  echo "Release $TAG already exists; nothing to do."
  exit 0
fi
if [[ "$TAG_EXISTS" == true && "$TAG_SHA" != "$RELEASE_SHA" ]]; then
  echo "Missing release for $TAG: rerun the release at $TAG_SHA, not $RELEASE_SHA" >&2
  exit 1
fi
OTHERS=$(jq -r '.[] | select(.author.login != "github-actions[bot]") | .html_url' <<<"$RELEASES")
if [[ -n "$OTHERS" ]]; then
  echo "A draft of $TAG that no workflow made is in the way; publish or delete it: $OTHERS" >&2
  exit 1
fi

# One program per target, no more and no fewer.
TARGETS=(x86_64-linux aarch64-linux aarch64-darwin)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/assets"
for target in "${TARGETS[@]}"; do
  program="$RELEASE_BINARIES/upstreamer-$target"
  if [[ ! -s "$program" ]]; then
    echo "No program for $target at $program" >&2
    exit 1
  fi
  cp "$program" "$WORK/assets/"
done
(cd "$WORK/assets" && sha256sum upstreamer-* >SHA256SUMS && cat SHA256SUMS)
# The LGPL and glibc's own notices go with every copy of a program that contains glibc.
cp nix/LICENSE-glibc.txt "$WORK/assets/"

PREV_TAG=$(git describe --tags --match 'v[0-9]*' --abbrev=0 "$RELEASE_SHA^" 2>/dev/null || true)
RANGE="$RELEASE_SHA"
if [[ -n "$PREV_TAG" ]]; then RANGE="$PREV_TAG..$RELEASE_SHA"; fi
{
  printf 'The programs below run without nix: [how to install one](https://github.com/%s/blob/%s/README.md#without-nix).\n\n' \
    "${GITHUB_REPOSITORY:?}" "$TAG"
  printf 'The Linux ones contain glibc, which is under the LGPL: LICENSE-glibc.txt has its licenses and where its source is.\n\n'
  printf 'Commits since %s:\n\n' "${PREV_TAG:-the start}"
  git log --reverse --format='- %s (%h)' "$RANGE" --
} >"$WORK/notes"

for id in $(jq '.[].id' <<<"$RELEASES"); do
  echo "Deleting the draft an earlier run left ($id)"
  gh api --method DELETE "repos/{owner}/{repo}/releases/$id"
done
gh release create "$TAG" --draft --target "$RELEASE_SHA" --title "upstreamer $TAG" \
  --notes-file "$WORK/notes" "$WORK/assets"/*

# GitHub's digests of what it holds, in the form of SHA256SUMS.
DRAFT=$(gh api --paginate 'repos/{owner}/{repo}/releases?per_page=100' |
  jq -es --arg tag "$TAG" '[.[][] | select(.tag_name == $tag)] | if length == 1 then .[0] else error("\(length) releases of \($tag)") end')
diff <(cd "$WORK/assets" && sha256sum -- * | sort -k 2) \
  <(jq -r '.assets[] | select(.state == "uploaded") | "\(.digest | ltrimstr("sha256:"))  \(.name)"' <<<"$DRAFT" | sort -k 2) || {
  echo "The draft of $TAG does not hold the files built here" >&2
  exit 1
}

if [[ "$TAG_EXISTS" != true ]]; then
  git config user.name "github-actions[bot]"
  git config user.email "github-actions[bot]@users.noreply.github.com"
  git tag -a "$TAG" "$RELEASE_SHA" -m "upstreamer $TAG"
  git push origin "refs/tags/$TAG"
fi
# `legacy`: the release with the highest version is the latest one, also when an older version's
# release is finished after it.
gh api --method PATCH "repos/{owner}/{repo}/releases/$(jq .id <<<"$DRAFT")" \
  -F draft=false -f make_latest=legacy --silent
echo "Released $TAG"
