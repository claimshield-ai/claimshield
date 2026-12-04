/** Locate X12 segments using exact source offsets, not visual line numbers.
 * Backend segmentIndex is zero-based from the '~'-separated segment stream.
 * Preserve all delimiters and characters, including fixed-width ISA fields.
 */
export function splitX12Segments(source) {
  const text = String(source || '');
  const terminator = text.startsWith('ISA') && text.length >= 106 ? text[105] : '~';
  const parts = [];
  let start = 0, index = 0, claimIndex = null, lineIndex = null;
  while (start < text.length) {
    const stop = text.indexOf(terminator, start);
    const end = stop < 0 ? text.length : stop + 1;
    const raw = text.slice(start, end);
    const trimmed = raw.trim();
    if (trimmed) {
      const tag = trimmed.split(/[\*|]/,1)[0];
      if (tag === 'CLM') { claimIndex = (claimIndex || 0) + 1; lineIndex = null; }
      else if (tag === 'LX' && claimIndex !== null) { lineIndex = (lineIndex || 0) + 1; }
      parts.push({ index, tag, text: raw, start, end, claimIndex, lineIndex });
    }
    index += 1;
    start = end;
    if (stop < 0) break;
  }
  return parts;
}

export function formatX12ForEditor(raw) {
  const text = String(raw || '');
  if (!text || /[\r\n]/.test(text)) return text;
  const terminator = text.startsWith('ISA') && text.length >= 106 ? text[105] : '~';
  return text.split(terminator).join(terminator + '\n').trimEnd();
}

export function locateFinding(finding, segments) {
  if (!finding || !segments?.length) return null;
  // Never guess: the authoritative segmentIndex identifies one precise occurrence.
  if (finding.segmentIndex !== null && finding.segmentIndex !== undefined && Number.isInteger(Number(finding.segmentIndex))) {
    return segments.find(s => s.index === Number(finding.segmentIndex)) || null;
  }
  const claim = Number(finding.claimIndex);
  const line = Number(finding.lineIndex);
  const scoped = segments.filter(s => (!finding.claimIndex || s.claimIndex === claim) && (!finding.lineIndex || s.lineIndex === line));
  const id = String(finding.ruleId || '').toUpperCase();
  const message = String(finding.message || '').toUpperCase();
  const tag = id.includes('DUPLICATE.INTERCHANGE') ? 'ISA'
    : id.includes('DUPLICATE') || id.includes('CLAIM.')|| id.includes('CLM') ? 'CLM'
    : id.includes('LX') ? 'LX' : id.includes('SV1') ? 'SV1'
    : id.includes('SV2') ? 'SV2' : id.includes('DTP') ? 'DTP' : id.includes('NDC') ? 'LIN'
    : (message.match(/\b(ISA|IEA|GS|GE|ST|SE|BHT|NM1|SBR|CLM|LX|SV1|SV2|DTP|HI|LIN|CTP|REF|N4)\b/) || [])[1];
  if (tag) return scoped.find(s => s.tag === tag) || null;
  if (id.includes('LINE.CHARGE') || id.includes('LINE.TYPE')) return scoped.find(s => ['SV1','SV2','SV3'].includes(s.tag)) || null;
  // Only unambiguous scope fallback; don't point to an unrelated X12 element.
  if (finding.lineIndex != null) return scoped.find(s => s.tag === 'LX') || null;
  if (finding.claimIndex != null) return scoped.find(s => s.tag === 'CLM') || null;
  return null;
}
