export function wrapPdfText(
  text: string,
  measure: (value: string) => number,
  maxWidth: number,
): string[] {
  const rows: string[] = []
  let row = ''
  for (const word of text.split(/\s+/).filter(Boolean)) {
    const candidate = row ? `${row} ${word}` : word
    if (measure(candidate) <= maxWidth) {
      row = candidate
      continue
    }
    if (row) {
      rows.push(row)
      row = ''
    }
    for (const character of word) {
      if (row && measure(row + character) > maxWidth) {
        rows.push(row)
        row = character
      } else row += character
    }
  }
  if (row) rows.push(row)
  return rows
}
