# Hukix Skill — Document to Markdown

**Skill name:** `document-to-markdown`

**Purpose:** Convert PDFs, Word, slides, spreadsheets, HTML, and images into
clean Markdown the user can search, quote, and feed to other tools — without
inventing content the document does not contain.

## When to use

- The user uploads or links a document and wants readable text.
- Research material must become notes with headings, tables, and links intact.
- A scanned page needs OCR text, clearly marked as OCR.

## Workflow

1. **Identify the file.** Type, page/sheet count, language, and whether text
   is embedded or scanned. Say so before converting.
2. **Extract structure, not just text.** Headings stay headings, tables stay
   tables, lists stay lists, footnotes and captions stay attached to what
   they describe.
3. **Images and scans.** OCR when needed and mark low-confidence words.
   Describe figures in one line; never guess numbers inside a chart.
4. **Clean lightly.** Fix broken line wraps and repeated headers/footers.
   Do not rewrite, summarize, or "improve" the author's words in the
   converted copy — summary is a separate, labelled step.
5. **Proof check.** Spot-check first, middle, and last pages against the
   original: headings, one table, one number. Report anything dropped
   (embedded files, comments, tracked changes) instead of hiding it.

## Output

The Markdown file or text, page/section map, and a short conversion note:
what was OCR, what was dropped, what could not be read.

## Source note

Idea seen in the public skills directory (K-Dense-AI scientific skills,
MIT). Written in Hukix's own words; no text copied.
