# Claims Intelligence — X12 error-to-payload highlighting

The Claims Intelligence page retains its original header tabs, sample dropdown, Prior Claim IDs field, Evaluate claim button, existing CMS 837P/837I validation profiles, and right-side Decision Intelligence panel.

## Usage
1. Open Claims Intelligence and choose a sample EDI payload.
2. Press **Evaluate claim**.
3. Hover a failure or warning in the right-side panel: the corresponding X12 segment is highlighted in yellow on the left.
4. Click the error (or focus it and press Enter/Space) to select the segment in the editable EDI textarea, ready for correction.
5. Edit the payload, then re-evaluate to refresh the findings.

## How segment matching works
- The backend's `segmentIndex` is a zero-based index in the X12 segment stream, so the UI maps it to the exact substring of the submitted editor content.
- If `segmentIndex` is absent, claim index, line index, rule identifier, and X12 tag are used where they give an unambiguous location.
- If the finding doesn't identify a trustworthy location, it remains visible but isn't highlighted rather than pointing to an unrelated segment.
- Sample content is visually formatted with one X12 segment per line. It preserves segment contents and delimiters; the optional newlines between segments are ignored by the existing X12 backend parser.
- EDI contents, prior IDs, validation decisions, and all backend routes are unchanged.

## Checks
- Existing Python backend tests: `python -m pytest -q python-risk/tests`.
- New UI mapping tests: `cd frontend && node --test src/x12FindingMap.test.mjs`.
- JSX syntax checked using the TypeScript compiler's JSX parser.
- Full `npm run build` not run because dependency installation was unavailable in offline mode; browser smoke test is still required.

## Caution
A finding with an exact segment index is matched precisely. Other findings only highlight when mapping is possible from the returned metadata. For production-grade X12 element-level annotations, return explicit `segmentIndex` and `elementIndex` on every validator finding.
