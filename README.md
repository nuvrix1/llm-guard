# LLM Guard

LLM Guard checks local files for instructions that could steer a language model. It looks for override attempts, hidden text, suspicious formatting, encoded directives, unexpected output changes and recognizable credentials. It can produce a separate copy of supported content for review.

## Installation

Use Linux with a mounted proc filesystem, Bash and Python 3.11 or later. Run these commands from the project directory.

```sh
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
./llm_guard --help
```

Install Tesseract and the language data needed for visual checks. The scanner uses the engine's default unless you pass `--ocr-languages` with installed language codes joined by `+`. To inspect barcode payloads, add `--barcodes on`. Use `--ocr off` only when you can accept gaps in visual coverage.

## Usage

Use a fresh path for each JSON report. Keep output directories separate from inputs.

```sh
./llm_guard audit INPUT --report audit.json
./llm_guard sanitize INPUT --report review.json --output OUTPUT
./llm_guard monitor INPUT --state-dir STATE
```

- `audit` inspects plain text, source files, static HTML, PDFs, PNG and JPEG images, and ZIP-family archives. Directory scans can correlate text across files within set limits.
- `sanitize` writes supported copies under `artifacts/`. By default, inputs requiring review stay out of the output. `--include-review-required` attempts a verified copy of reviewable inputs. Quarantine and error verdicts block output. For native PDF text, add `--pdf-text` to reconcile extracted text with findings from the original PDF.
- `monitor DIRECTORY --state-dir STATE` checks a directory once and creates a local HTML report, JSON and a SQLite cache. Pick a private state directory outside the source tree. `--watch` repeats the check. `--status` reads the saved snapshot. Monitoring evaluates individual files and skips cross-file correlation.

## Read the report

Start with `injection_assessment` and its coverage gaps. Use `records` for individual findings, source hashes, limitations and derived copies. A scan can report a general file risk even when it finds no injected instructions. Successful audits and projections return zero. Exit code 2 can indicate findings, incomplete checks or invalid arguments. Check the report and any error output.

Before using a derived copy, check its `sanitized` verdict, digest and size. Review the original findings and any coverage gaps. Verify that `execution_identity.stable_during_scan` is true. Keep untrusted documents separate from instructions, even after scanning.

The scanner uses bounded heuristics. It can miss directives, especially in unsupported formats or languages, and can flag legitimate quotations. It cannot guarantee that a document is safe or anonymous. Use a restricted environment to parse hostile inputs.

**Keep reports and generated files private.** Reports can contain file hashes, runtime details and settings. Monitor state also includes paths, history and potentially sensitive source excerpts. A sanitized copy can still contain personal information.

## License

Copyright (C) 2026 LLM Guard contributors.

You may redistribute and modify this package under the [GNU Affero General Public License, version 3 only](LICENSE) (`AGPL-3.0-only`). It comes without any warranty, including implied warranties of merchantability or fitness for a particular purpose.

The PDF processors use separately installed PyMuPDF. See [PyMuPDF's licensing terms](https://github.com/pymupdf/PyMuPDF/blob/1.27.2/README.md#license-and-copyright).
