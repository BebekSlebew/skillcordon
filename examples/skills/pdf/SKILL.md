---
name: pdf
description: Read and work with PDF files — extract text and tables, fill form fields, merge or split pages. Use when the user provides a .pdf or asks for one to be produced.
---

# Working with PDFs

Start by checking what you actually have: page count, whether the text
layer exists, and whether the file is a form. Scanned pages have no text
to extract; say so and ask about OCR instead of guessing at contents.

Extracting:

- Pull text page by page and keep the page numbers, so quotes can be
  traced back to where they came from.
- Tables rarely survive extraction intact. Rebuild them from cell
  positions and sanity-check totals against the printed ones.
- Keep the original file untouched. Write results to a new file.

Forms:

- List the field names first and show the user what will be filled in
  before writing anything.
- Fill a copy, then re-open the copy to confirm the values stuck and
  the layout did not shift.

When producing a PDF, check the output page by page for overflowed text
and missing glyphs before calling it done.
