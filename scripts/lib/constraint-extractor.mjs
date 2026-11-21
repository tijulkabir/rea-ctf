/**
 * REA // CTF Constraint Extractor
 * Parses decompiled C pseudocode from Ghidra and translates validation
 * logic into Z3 constraint equations (unrolled, array tables, and loop bodies).
 */

export function extractConstraints(pseudocode, flagVar = "flag") {
  const constraints = [];
  const lines = pseudocode.split(/\r?\n/);

  // Track detected flag length from loops or array bounds
  let detectedFlagLen = 32;
  let flagLenExplicit = false;

  // 1. Table Extraction (static arrays & sequential byte writes)
  const tables = {};

  const arrayDeclRegex =
    /(?:const\s+)?(?:unsigned\s+)?(?:char|byte|int|uint|long|undefined\d*)\s+([a-zA-Z_]\w*)\s*(?:\[\s*(\d*)\s*\])?\s*=\s*\{([^}]+)\}/gs;
  let arrayMatch;
  while ((arrayMatch = arrayDeclRegex.exec(pseudocode)) !== null) {
    const tableName = arrayMatch[1];
    const rawItems = arrayMatch[3].split(",");
    const values = [];
    for (const item of rawItems) {
      const clean = item.trim();
      const numMatch = clean.match(/^(?:0x[0-9a-fA-F]+|-?\d+)/);
      if (numMatch) {
        const val = parseInt(
          numMatch[0],
          numMatch[0].startsWith("0x") ? 16 : 10,
        );
        if (!isNaN(val)) values.push(val);
      }
    }
    if (values.length > 0) {
      tables[tableName] = values;
    }
  }

  const assignRegex = /([a-zA-Z_]\w*)\[(\d+)\]\s*=\s*(0x[0-9a-fA-F]+|\d+);/g;
  let assignMatch;
  while ((assignMatch = assignRegex.exec(pseudocode)) !== null) {
    const tableName = assignMatch[1];
    const idx = parseInt(assignMatch[2]);
    const val = parseInt(
      assignMatch[3],
      assignMatch[3].startsWith("0x") ? 16 : 10,
    );
    if (!tables[tableName]) {
      tables[tableName] = [];
    }
    tables[tableName][idx] = val;
  }

  // 2. Scan for loop headers: for (var = 0; var < BOUND; ...)
  const loopHeaderRegex =
    /for\s*\(\s*(?:(?:unsigned\s+)?(?:int\d+_t|int|uint|long|size_t|ulong)\s+)?([a-zA-Z_]\w*)\s*=\s*(\d+)\s*;\s*\1\s*(<|<=|!=)\s*(0x[0-9a-fA-F]+|\d+)\s*;/g;
  let loopMatch;
  const detectedLoops = [];

  while ((loopMatch = loopHeaderRegex.exec(pseudocode)) !== null) {
    const loopVar = loopMatch[1];
    const startVal = parseInt(loopMatch[2]);
    const cmpOp = loopMatch[3];
    const rawBound = loopMatch[4];
    const numBound = parseInt(rawBound, rawBound.startsWith("0x") ? 16 : 10);
    const bound = cmpOp === "<=" ? numBound + 1 : numBound;

    if (bound > 0 && bound < 1024) {
      if (!flagLenExplicit) {
        detectedFlagLen = bound;
      } else {
        detectedFlagLen = Math.max(detectedFlagLen, bound);
      }
    }

    const afterLoop = pseudocode.slice(
      loopMatch.index + loopMatch[0].length,
      loopMatch.index + loopMatch[0].length + 600,
    );
    detectedLoops.push({
      loopVar,
      startVal,
      bound,
      bodySnippet: afterLoop,
    });
  }

  // Check explicit strlen check: strlen(input) != 0xXX
  const lenPattern = /strlen\([^)]+\)\s*(?:==|!=)\s*(0x[0-9a-fA-F]+|\d+)/;
  for (const line of lines) {
    const lenMatch = line.match(lenPattern);
    if (lenMatch) {
      const val = parseInt(lenMatch[1], lenMatch[1].startsWith("0x") ? 16 : 10);
      if (!isNaN(val) && val > 0 && val < 512) {
        detectedFlagLen = val;
        flagLenExplicit = true;
      }
    }
  }

  const inputVarGroup = `(?:param_\\d+|input|v\\d+|buffer|flag|local_\\w+|a\\d+|str|data)`;

  // 3. Process each detected loop for body equations
  for (const loop of detectedLoops) {
    const { loopVar, startVal, bound, bodySnippet } = loop;
    const bodyLines = bodySnippet.split(/\r?\n/).slice(0, 10);

    for (const bl of bodyLines) {
      const trimmed = bl.trim();
      if (!trimmed || trimmed.startsWith("//")) continue;

      const cleanLine = trimmed.replace(
        /\((?:char|byte|int\d*|uint\d*|long|ulong|undefined\d*)\s*\*?\)/g,
        "",
      );

      // Check: (input[var] ^ KEY[var % M]) == TARGET[var] or != TARGET[var]
      const keyArrXorRegex = new RegExp(
        `\\(?\\s*${inputVarGroup}\\[${loopVar}\\]\\s*\\^\\s*([a-zA-Z_]\\w*)\\[${loopVar}(?:\\s*%\\s*(\\d+))?\\]\\s*\\)?\\s*(?:==|!=)\\s*([a-zA-Z_]\\w*)\\[${loopVar}\\]`,
      );
      const keyArrXorMatch = cleanLine.match(keyArrXorRegex);
      if (keyArrXorMatch) {
        const keyTable = keyArrXorMatch[1];
        const modulo = keyArrXorMatch[2] ? parseInt(keyArrXorMatch[2]) : null;
        const targetTable = keyArrXorMatch[3];

        let tableDefs = "";
        if (tables[targetTable]) {
          tableDefs += `    ${targetTable} = [${tables[targetTable].map((v) => "0x" + v.toString(16)).join(", ")}]\n`;
        }
        if (tables[keyTable]) {
          tableDefs += `    ${keyTable} = [${tables[keyTable].map((v) => "0x" + v.toString(16)).join(", ")}]\n`;
        }

        const keyExpr = modulo
          ? `${keyTable}[${loopVar} % ${modulo}]`
          : `${keyTable}[${loopVar}]`;
        const code = `${tableDefs}    for ${loopVar} in range(${startVal}, min(FLAG_LEN, ${bound})):\n        s.add(${flagVar}[${loopVar}] ^ ${keyExpr} == ${targetTable}[${loopVar}])`;

        constraints.push({
          type: "loop_xor_keytable",
          loopVar,
          bound,
          comment: trimmed,
          code,
        });
        continue;
      }

      // Check: (input[var] ^ CONST) == TARGET[var] or != TARGET[var]
      const constXorRegex = new RegExp(
        `\\(?\\s*(?:${inputVarGroup}\\[${loopVar}\\]\\s*\\^\\s*(0x[0-9a-fA-F]+|\\d+)|(0x[0-9a-fA-F]+|\\d+)\\s*\\^\\s*${inputVarGroup}\\[${loopVar}\\])\\s*\\)?\\s*(?:==|!=)\\s*([a-zA-Z_]\\w*)\\[${loopVar}\\]`,
      );
      const constXorMatch = cleanLine.match(constXorRegex);
      if (constXorMatch) {
        const keyConst = constXorMatch[1] || constXorMatch[2];
        const targetTable = constXorMatch[3];

        let tableDefs = "";
        if (tables[targetTable]) {
          tableDefs += `    ${targetTable} = [${tables[targetTable].map((v) => "0x" + v.toString(16)).join(", ")}]\n`;
        }

        const code = `${tableDefs}    for ${loopVar} in range(${startVal}, min(FLAG_LEN, ${bound})):\n        s.add(${flagVar}[${loopVar}] ^ ${keyConst} == ${targetTable}[${loopVar}])`;

        constraints.push({
          type: "loop_xor_const",
          loopVar,
          bound,
          comment: trimmed,
          code,
        });
        continue;
      }

      // Check: (input[var] + CONST) == TARGET[var] or != TARGET[var]
      const constAddRegex = new RegExp(
        `\\(?\\s*${inputVarGroup}\\[${loopVar}\\]\\s*\\+\\s*(0x[0-9a-fA-F]+|\\d+)\\s*\\)?\\s*(?:==|!=)\\s*([a-zA-Z_]\\w*)\\[${loopVar}\\]`,
      );
      const constAddMatch = cleanLine.match(constAddRegex);
      if (constAddMatch) {
        const addConst = constAddMatch[1];
        const targetTable = constAddMatch[2];

        let tableDefs = "";
        if (tables[targetTable]) {
          tableDefs += `    ${targetTable} = [${tables[targetTable].map((v) => "0x" + v.toString(16)).join(", ")}]\n`;
        }

        const code = `${tableDefs}    for ${loopVar} in range(${startVal}, min(FLAG_LEN, ${bound})):\n        s.add((${flagVar}[${loopVar}] + ${addConst}) & 0xFF == ${targetTable}[${loopVar}])`;

        constraints.push({
          type: "loop_add_const",
          loopVar,
          bound,
          comment: trimmed,
          code,
        });
        continue;
      }

      // Check: input[var] == TARGET[var] or != TARGET[var]
      const directEqRegex = new RegExp(
        `${inputVarGroup}\\[${loopVar}\\]\\s*(?:==|!=)\\s*([a-zA-Z_]\\w*)\\[${loopVar}\\]`,
      );
      const directEqMatch = cleanLine.match(directEqRegex);
      if (directEqMatch) {
        const targetTable = directEqMatch[1];

        let tableDefs = "";
        if (tables[targetTable]) {
          tableDefs += `    ${targetTable} = [${tables[targetTable].map((v) => "0x" + v.toString(16)).join(", ")}]\n`;
        }

        const code = `${tableDefs}    for ${loopVar} in range(${startVal}, min(FLAG_LEN, ${bound})):\n        s.add(${flagVar}[${loopVar}] == ${targetTable}[${loopVar}])`;

        constraints.push({
          type: "loop_direct_eq",
          loopVar,
          bound,
          comment: trimmed,
          code,
        });
        continue;
      }
    }
  }

  // 4. Also run unrolled static checks
  const xorPattern = new RegExp(
    `${inputVarGroup}\\[(\\d+)\\]\\s*\\^\\s*(0x[0-9a-fA-F]+|\\d+)\\s*(?:==|!=)\\s*(0x[0-9a-fA-F]+|\\d+)`,
  );
  const eqPattern = new RegExp(
    `${inputVarGroup}\\[(\\d+)\\]\\s*(?:==|!=)\\s*(0x[0-9a-fA-F]+|\\d+)`,
  );
  const addPattern = new RegExp(
    `${inputVarGroup}\\[(\\d+)\\]\\s*\\+\\s*${inputVarGroup}\\[(\\d+)\\]\\s*(?:==|!=)\\s*(0x[0-9a-fA-F]+|\\d+)`,
  );
  const mulPattern = new RegExp(
    `${inputVarGroup}\\[(\\d+)\\]\\s*\\*\\s*(0x[0-9a-fA-F]+|\\d+)\\s*(?:==|!=)\\s*(0x[0-9a-fA-F]+|\\d+)`,
  );

  for (const line of lines) {
    const trimmed = line.trim();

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

  return {
    flagLength: detectedFlagLen,
    tables,
    constraints,
  };
}
