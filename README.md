# Rizin advisory GLM review

A maintainer selects a public pull request and its exact head and base commits. The action reviews C/C++ changes for Rizin and publishes one GitHub review with inline, non-blocking inspection points. Each comment names a defect category, an added line and optionally a second line to inspect. Reviewers decide whether the concern is valid.

This is a deliberately reduced fork of secondsky/z.ai-code-review-bot v2.0.0 at `76d476d301f654306b813158924c85bfb92ebf51`. The distribution uses Node 24 built-ins directly. There is no npm install, generated bundle, ast-grep, command handler, scheduled trigger or PR-controlled configuration. The root action requires one of the following four stages. Use the companion SHA-pinned Rizin workflow to enforce their order and credential separation.

| Stage | Job credentials | Operation and data passed on |
|---|---|---|
| authorize | Repository job token, PR read | Checks the dispatching user’s effective repository permission, the public PR, both SHAs and the base branch. |
| screen | No workflow secrets. GitHub permissions empty. | Reads the public immutable comparison and screens it with local rules and Gitleaks. Exports only the SHA-256 fingerprint. |
| infer | Standard Z.ai Model API key only. GitHub permissions empty. | Reconstructs the same input, compares its fingerprint and rechecks the current PR. Makes one non-retried call. Exports only validated category codes, file indexes and line numbers. |
| publish | Repository job token, PR write | Rechecks the public comparison and current head/base. Posts maintainer-written comment text with an explicit GitHub review commit ID. |

## Data and scope

Only public PRs targeting protected `dev` are eligible. Every changed file must be a `.c`, `.h`, `.cpp` or `.hpp` file under `librz/`, `binrz/`, `test/unit/` or `test/integration/`. Both names of a rename must qualify. Hidden paths, sensitive names, missing patches and inconsistent hunk counts stop the entire review. The domain for the standard Model API is fixed to `api.z.ai`. The request contains a fixed instruction and the eligible filenames, rename metadata, status and complete patches, including deleted and surrounding lines. PR bodies, titles, discussions and commit messages are omitted.

Limits per dispatch are 12 files, 24,000 UTF-8 patch bytes, one model request, 1,200 requested completion tokens and 8 inspection points. A fresh manual dispatch can incur a new charge. Use a dedicated key and a project or billing limit as well. The model cannot supply free-form comment text, links, command lines or the path of an unrelated file. Each finding must reference an added line. A green workflow run means the process completed. This pilot is advisory.

## Verification

Fork CI uses the runner’s Node 24 action runtime for the tests. Locally, run `node --test test/*.test.mjs` with Node 24 on Linux x86-64. The real scanner test downloads the pinned public Gitleaks archive. For an offline test, set `TEST_GITLEAKS_ARCHIVE` to that archive. Only the test harness recognizes this override. The production action checks both the downloaded archive and extracted executable before each use. Linux x86-64 is required only for the scanner job.

This fork keeps the upstream MIT notice in LICENSE. The external native scanner is downloaded from the Gitleaks project’s release and runs in a fresh empty directory. [Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1)

### Updating Gitleaks

The scanner stage downloads the official compressed release, verifies its SHA-256, decompresses it with Node's built-in zlib, and verifies the executable before running it. The byte range in `src/scanner.mjs` applies to that exact archive. To prepare an upgrade, verify the new archive against the publisher's release checksums, then inspect its member and derive the new constants. The following maintenance command uses Python's standard library.

```sh
python3 - gitleaks_linux_x64.tar.gz <<'PY'
import gzip, hashlib, pathlib, sys, tarfile

archive = pathlib.Path(sys.argv[1])
with tarfile.open(archive, 'r:gz') as tar:
    member = tar.getmember('gitleaks')
    assert member.isfile()
    binary = tar.extractfile(member).read()
print('archive SHA-256', hashlib.sha256(archive.read_bytes()).hexdigest())
print('member offset and size', member.offset_data, member.size)
print('decompressed size', len(gzip.decompress(archive.read_bytes())))
print('binary SHA-256', hashlib.sha256(binary).hexdigest())
PY
```

Review the rules and release changes, then run the scanner tests with the new archive. Python is used only to inspect a future release. The deployed action needs Node 24 and the verified Gitleaks executable.
