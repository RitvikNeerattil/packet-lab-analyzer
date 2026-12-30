# Public release checklist

Audit of 2026-12-29 and 30 by Claude. The repository was made public on 2026-12-29 on the
owner's decision, after a first scan and before this full audit.

The scans covered everything GitHub had at `main` commit `631c776`: 127 commits on all
branches and pull requests, including replaced ones, every version of every file, and the
text of all pull requests, comments and reviews. Only the pull request that adds this file
came later. CI scans it for secrets.

## Results

| Check | Result |
|---|---|
| Secrets in the whole history (gitleaks 8.30.1) | One hit: an invented sample token in the first draft of `docs/SPEC.md`. Never a credential. Listed in `.gitleaksignore`. CI scans every pull request. |
| `.env` files, keys, tokens, databases, logs | None in any commit. Only `.env.example`, without values for secrets. |
| Large binaries | None. The largest file is a demo capture of 0.7 MB. |
| IP addresses | Only documentation ranges, protocol constants (such as `0.0.0.0` and multicast groups), the private range used by Compose, the cloud metadata address in the deployment guide, and public resolver addresses and version-like numbers as test strings. |
| MAC addresses | Only `00:00:5E:00:53:xx`, broadcast, zero and protocol multicast addresses, and one locally administered address in a test. |
| E-mail addresses | None of a person. Commits use GitHub's noreply address. One invented address is a test string. |
| Names | The owner's GitHub name and account, in commits and links. Nothing else. |
| Local paths, computer names | None. |
| Demo captures | Six, all made by `testgen/`. Every address in every packet was read back with a separate script. None is outside the documentation ranges, apart from the broadcast and zero MAC addresses. |
| Screenshots | Taken by CI from the running stack with a demo capture. No metadata except color and resolution. One is cropped. |
| Public sample captures | None used. |
| Known vulnerabilities (pip-audit, npm audit) | None in 54 Python packages and the npm packages. |
| CI | Actions pinned by commit, read-only token, no repository secrets, no deploy keys, no webhooks. |

History was not rewritten, because nothing in it needs removing.

## Licences

**No licence is set. Without one, nobody else may use, change or share the code.** The
owner has to choose.

Recommendation: **MIT for the whole repository**, with a note about scapy.

- Scapy is licensed under GPL-2.0-only. Only `engine/` and `testgen/` import it. MIT code may
  be combined with it, but whoever passes on the engine together with scapy, for example as
  the built parser image, has to follow the GPL for that combination.
- GPL-2.0-only for the whole repository would be a problem. The backend uses `anthropic`
  (Apache-2.0) and `psycopg` (LGPL-3.0), and neither can be combined with GPL-2.0-only code.
- The backend does not contain or import scapy or the engine. It talks to the parser over a
  socket.

This is a technical reading of the licences, not legal advice.

| Used by | Licences of the dependencies |
|---|---|
| Engine, generator | scapy: GPL-2.0-only |
| Backend | MIT, BSD, Apache-2.0, PSF-2.0. `psycopg`: LGPL-3.0-only |
| Web page | `react`, `react-dom`, `scheduler`: MIT |
| Development only | MIT, BSD, Apache-2.0, ISC, MPL-2.0, BlueOak-1.0.0, CC-BY-4.0 |

The repository contains no third-party source code, fonts, icons or data. Built images do
contain the dependencies, so publishing images means including their licence texts. The
project does not publish any.

## Left for the owner

- [ ] Choose a licence and add `LICENSE`.
- [ ] Turn on secret scanning with push protection, Dependabot alerts and private
      vulnerability reporting. All are off.
- [ ] Protect `main`: require a pull request and green checks. It is not protected, so the
      review rule rests on discipline alone.
- [ ] Add a description and topics to the repository.
- [ ] Decide whether `RESUME_NOTES.md` should stay public.

## Known limits of the project

- Accuracy was measured on synthetic captures only.
- No real LLM provider has been called.
- The seccomp filter and the containers were tested on x86-64 Linux only.
