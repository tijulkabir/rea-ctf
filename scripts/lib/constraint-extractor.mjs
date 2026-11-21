/**
 * REA // CTF Constraint Extractor
 * Parses decompiled C pseudocode from Ghidra and translates validation
 * logic into Z3 constraint equations.
 */

export function extractConstraints(pseudocode, flagVar = "flag") {
  const constraints = [];
  const lines = pseudocode.split(/\r?\n/);

  // Track detected flag length from loops or array bounds
  let detectedFlagLen = 32;

  // Regexes for common CTF validation patterns
  // Pattern 1: (input[i] ^ 0xXX) == 0xYY or input[i] ^ 0xXX != 0xYY (fail branch)
  const xorPattern =
    /(?:param_\d+|input|v\d+|buffer|flag|local_\w+)\[(\d+)\]\s*\^\s*(0x[0-9a-fA-F]+|\d+)\s*(?:==|!=)\s*(0x[0-9a-fA-F]+|\d+)/;

  // Pattern 2: input[i] == 0xXX or input[i] != 0xXX
  const eqPattern =
    /(?:param_\d+|input|v\d+|buffer|flag|local_\w+)\[(\d+)\]\s*(?:==|!=)\s*(0x[0-9a-fA-F]+|\d+)/;

  // Pattern 3: input[i] + input[j] == 0xXX
  const addPattern =
    /(?:param_\d+|input|v\d+|buffer|flag|local_\w+)\[(\d+)\]\s*\+\s*(?:param_\d+|input|v\d+|buffer|flag|local_\w+)\[(\d+)\]\s*(?:==|!=)\s*(0x[0-9a-fA-F]+|\d+)/;

  // Pattern 4: (input[i] * CONST) == 0xXX
  const mulPattern =
    /(?:param_\d+|input|v\d+|buffer|flag|local_\w+)\[(\d+)\]\s*\*\s*(0x[0-9a-fA-F]+|\d+)\s*(?:==|!=)\s*(0x[0-9a-fA-F]+|\d+)/;

  // Pattern 5: Length check: strlen(input) != 0xXX
  const lenPattern = /strlen\([^)]+\)\s*(?:==|!=)\s*(0x[0-9a-fA-F]+|\d+)/;

  for (const line of lines) {
    const trimmed = line.trim();

    // Check length
    const lenMatch = trimmed.match(lenPattern);
    if (lenMatch) {
      const val = parseInt(lenMatch[1]);
      if (!isNaN(val) && val > 0 && val < 512) {
        detectedFlagLen = val;
      }
    }

    // Check XOR
    const xorMatch = trimmed.match(xorPattern);
    if (xorMatch) {
      const idx = parseInt(xorMatch[1]);
      const key = xorMatch[2];
      const target = xorMatch[3];
      constraints.push({
        type: "xor",
        index: idx,
        comment: trimmed,
        code: `s.add(${flagVar}[${idx}] ^ ${key} == ${target})`,
      });
      if (idx + 1 > detectedFlagLen) detectedFlagLen = idx + 1;
      continue;
    }

    // Check addition between two indices
    const addMatch = trimmed.match(addPattern);
    if (addMatch) {
      const idx1 = parseInt(addMatch[1]);
      const idx2 = parseInt(addMatch[2]);
      const target = addMatch[3];
      constraints.push({
        type: "add",
        indices: [idx1, idx2],
        comment: trimmed,
        code: `s.add(${flagVar}[${idx1}] + ${flagVar}[${idx2}] == ${target})`,
      });
      if (Math.max(idx1, idx2) + 1 > detectedFlagLen)
        detectedFlagLen = Math.max(idx1, idx2) + 1;
      continue;
    }

    // Check multiplication
    const mulMatch = trimmed.match(mulPattern);
    if (mulMatch) {
      const idx = parseInt(mulMatch[1]);
      const mult = mulMatch[2];
      const target = mulMatch[3];
      constraints.push({
        type: "mul",
        index: idx,
        comment: trimmed,
        code: `s.add((${flagVar}[${idx}] * ${mult}) & 0xFF == ${target} & 0xFF)`,
      });
      if (idx + 1 > detectedFlagLen) detectedFlagLen = idx + 1;
      continue;
    }

    // Check direct equality
    const eqMatch = trimmed.match(eqPattern);
    if (eqMatch) {
      const idx = parseInt(eqMatch[1]);
      const target = eqMatch[2];
      constraints.push({
        type: "equality",
        index: idx,
        comment: trimmed,
        code: `s.add(${flagVar}[${idx}] == ${target})`,
      });
      if (idx + 1 > detectedFlagLen) detectedFlagLen = idx + 1;
      continue;
    }
  }

  // Pattern 6 (D7): Loop-indexed patterns like for (i=0; i<N; i=i+1)
  const loopHdr =
    /for\s*\(\s*\w+\s*=\s*0\s*;\s*\w+\s*[<!]=?\s*(0x[0-9a-fA-F]+|\d+)/;
  for (const line of lines) {
    const lh = line.match(loopHdr);
    if (lh) {
      const n = parseInt(lh[1], lh[1].startsWith("0x") ? 16 : 10);
      if (!isNaN(n) && n > 0 && n < 512) {
        detectedFlagLen = n;
      }
    }
  }

  return {
    flagLength: detectedFlagLen,
    constraints,
  };
}
