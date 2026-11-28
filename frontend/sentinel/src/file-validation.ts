export async function validateFile(file: File) {
  if (!file.name.toLowerCase().endsWith('.py'))
    throw new Error('Formato inválido. Selecione um arquivo Python (.py).')
  if (!file.size)
    throw new Error(
      'O arquivo está vazio. Selecione um arquivo Python com código.',
    )
  if (file.size > 1024 * 1024)
    throw new Error('O arquivo excede 1 MB. Escolha um arquivo menor.')
  const content = await file.text()
  if (!content.trim())
    throw new Error(
      'O arquivo está vazio. Inclua código Python, não apenas espaços.',
    )
  if (content.includes('\0') || content.includes('\uFFFD'))
    throw new Error('O arquivo deve conter texto Python em UTF-8.')
  return content
}
