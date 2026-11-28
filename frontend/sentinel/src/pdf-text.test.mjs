import { test } from 'node:test'
import assert from 'node:assert/strict'
import { PDFDocument, StandardFonts } from 'pdf-lib'
import { wrapPdfText } from './pdf-text.ts'

test('PDF wraps long source tokens inside page margins without losing evidence', async () => {
  const document = await PDFDocument.create()
  const font = await document.embedFont(StandardFonts.Helvetica)
  const text = 'Evidência: ' + 'UNBROKEN_TOKEN'.repeat(80) + ' fim'
  const rows = wrapPdfText(text, (row) => font.widthOfTextAtSize(row, 11), 495)
  assert.ok(rows.length > 5)
  assert.ok(rows.every((row) => font.widthOfTextAtSize(row, 11) <= 495))
  assert.equal(rows.join('').replace(/\s/g, ''), text.replace(/\s/g, ''))
})
