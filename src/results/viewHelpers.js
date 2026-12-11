export const PAGE_SIZE = 50

export function locationLabel(location) {
  if (!location) {
    return 'Location unavailable'
  }
  const { relativePath, startLine, startColumn, endLine, endColumn } = location
  let label = relativePath
  if (startLine != null) {
    label += `:${startLine}`
    if (startColumn != null) {
      label += `:${startColumn}`
    }
    if (
      endLine != null &&
      (endLine !== startLine || endColumn !== startColumn)
    ) {
      label += `–${endLine}`
      if (endColumn != null) {
        label += `:${endColumn}`
      }
    }
  }
  return label
}
