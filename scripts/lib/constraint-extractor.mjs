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

  // 2. Scan for loop headers: for (var = 0; var < BOUND; ...) or i = 0; while (i < BOUND)
  const loopHeaderRegex =
    /for\s*\(\s*(?:(?:unsigned\s+)?(?:int\d+_t|int|uint|long|size_t|ulong)\s+)?([a-zA-Z_]\w*)\s*=\s*(\d+)\s*;\s*\1\s*(<|<=|!=)\s*(0x[0-9a-fA-F]+|\d+)\s*;/g;
  const whileHeaderRegex =
    /(?:(?:unsigned\s+)?(?:int\d+_t|int|uint|long|size_t|ulong)\s+)?([a-zA-Z_]\w*)\s*=\s*(\d+)\s*;\s*while\s*\(\s*\1\s*(<|<=|!=)\s*(0x[0-9a-fA-F]+|\d+)\s*\)/g;
  let loopMatch;
  const detectedLoops = [];

  const pushLoop = (loopVar, startVal, cmpOp, rawBound, bodyStart, isWhile) => {
    const numBound = parseInt(rawBound, rawBound.startsWith("0x") ? 16 : 10);
    const bound = cmpOp === "<=" ? numBound + 1 : numBound;
    if (bound > 0 && bound < 1024) {
      detectedFlagLen = !flagLenExplicit
        ? bound
        : Math.max(detectedFlagLen, bound);
    }
    const afterLoop = pseudocode.slice(bodyStart, bodyStart + 600);
    const body = isWhile
      ? loopBody(pseudocode, bodyStart, true)
      : loopBody(pseudocode, bodyStart, false);
    detectedLoops.push({
      loopVar,
      startVal,
      bound,
      bodySnippet: afterLoop,
      body,
      matched: false,
    });
  };

  while ((loopMatch = loopHeaderRegex.exec(pseudocode)) !== null) {
    pushLoop(
      loopMatch[1],
      parseInt(loopMatch[2]),
      loopMatch[3],
      loopMatch[4],
      loopMatch.index + loopMatch[0].length,
      false,
    );
  }
  while ((loopMatch = whileHeaderRegex.exec(pseudocode)) !== null) {
    pushLoop(
      loopMatch[1],
      parseInt(loopMatch[2]),
      loopMatch[3],
      loopMatch[4],
      loopMatch.index + loopMatch[0].length,
      true,
    );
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
    const before = constraints.length;
    const bodyLines = bodySnippet.split(/\r?\n/).slice(0, 10);

    for (const bl of bodyLines) {
      const trimmed = bl.trim();
      if (!trimmed || trimmed.startsWith("//")) continue;

      const cleanLine = trimmed
        .replace(
          /\((?:char|byte|int\d*|uint\d*|long|ulong|undefined\d*)\s*\*?\)/g,
          "",
        )
        .replace(
          /\*\s*\(?\s*([a-zA-Z_]\w*)\s*\+\s*([a-zA-Z_]\w*)\s*\)?/g,
          "$1[$2]",
        )
        .replace(
          new RegExp(`\\(\\s*(${inputVarGroup}\\[${loopVar}\\])\\s*\\)`, "g"),
          "$1",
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

      // Check: (input[var] +|- CONST) == TARGET[var] or != TARGET[var]
      const constAddRegex = new RegExp(
        `\\(?\\s*${inputVarGroup}\\[${loopVar}\\]\\s*([+-])\\s*(0x[0-9a-fA-F]+|\\d+)\\s*\\)?\\s*(?:==|!=)\\s*([a-zA-Z_]\\w*)\\[${loopVar}\\]`,
      );
      const constAddMatch = cleanLine.match(constAddRegex);
      if (constAddMatch) {
        const op = constAddMatch[1];
        const addConst = constAddMatch[2];
        const targetTable = constAddMatch[3];

        let tableDefs = "";
        if (tables[targetTable]) {
          tableDefs += `    ${targetTable} = [${tables[targetTable].map((v) => "0x" + v.toString(16)).join(", ")}]\n`;
        }

        const code = `${tableDefs}    for ${loopVar} in range(${startVal}, min(FLAG_LEN, ${bound})):\n        s.add((${flagVar}[${loopVar}] ${op} ${addConst}) & 0xFF == ${targetTable}[${loopVar}])`;

        constraints.push({
          type: op === "+" ? "loop_add_const" : "loop_sub_const",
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
    loop.matched = constraints.length > before;
  }

  // 3b. Loops that touch the input but matched no linear template: classify the
  //     transform so the pipeline can hand them to the micro-execution oracle.
  const unmatchedLoops = [];
  for (const loop of detectedLoops) {
    if (loop.matched || !loop.body) continue;
    const info = classifyLoopTransform(loop.body, loop.loopVar, inputVarGroup);
    if (!info.touchesInput) continue;
    const targetHex =
      info.targetTable && tables[info.targetTable]
        ? Buffer.from(
            tables[info.targetTable].slice(0, loop.bound).map((v) => v & 0xff),
          ).toString("hex")
        : null;
    unmatchedLoops.push({
      loopVar: loop.loopVar,
      bound: loop.bound,
      ops: info.ops,
      nonLinear: info.nonLinear,
      targetTable: info.targetTable,
      targetHex,
      body: loop.body.trim(),
    });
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
    unmatchedLoops,
    nonLinearLoops: unmatchedLoops.filter((l) => l.nonLinear),
  };
}

/** Body text of the loop whose header ends at `headerEnd` (brace-matched, or single statement). */
export function loopBody(src, headerEnd, isWhile = false) {
  let i = headerEnd;
  let depth = 1;
  if (!isWhile) {
    // headerEnd sits after "for (init; cond;" — skip the increment clause to the closing ')'
    while (i < src.length && depth > 0) {
      if (src[i] === "(") depth++;
      else if (src[i] === ")") depth--;
      i++;
    }
  }
  while (i < src.length && /\s/.test(src[i])) i++;
  if (src[i] !== "{") {
    const semi = src.indexOf(";", i);
    return semi < 0 ? src.slice(i) : src.slice(i, semi + 1);
  }
  const open = i;
  depth = 0;
  for (; i < src.length; i++) {
    if (src[i] === "{") depth++;
    else if (src[i] === "}") {
      depth--;
      if (depth === 0) return src.slice(open + 1, i);
    }
  }
  return src.slice(open + 1);
}

/**
 * Variables carried across iterations: assigned in the body AND read before
 * (or within the right-hand side of) their first assignment in program order.
 */
export function loopCarriedVars(body, loopVar) {
  const stmts = body
    .split(/;|\{|\}/)
    .map((s) => s.trim())
    .filter(Boolean);
  const assigned = new Set();
  for (const s of stmts) {
    const m = s.match(/^([A-Za-z_]\w*)\s*(?:[+\-*/%&|^]|<<|>>)?=(?!=)/);
    if (m && m[1] !== loopVar) assigned.add(m[1]);
  }
  const carried = [];
  for (const name of assigned) {
    const word = new RegExp(`\\b${name}\\b`);
    for (const s of stmts) {
      const m = s.match(
        /^([A-Za-z_]\w*)\s*((?:[+\-*/%&|^]|<<|>>)?)=(?!=)(.*)$/,
      );
      if (m && m[1] === name) {
        if (m[2] || word.test(m[3])) carried.push(name); // compound op or self-referencing first assignment
        break;
      }
      if (word.test(s)) {
        carried.push(name); // read before first assignment
        break;
      }
    }
  }
  return carried;
}

/** Operation inventory of a loop body relative to its induction variable. */
export function classifyLoopTransform(body, loopVar, inputVarGroup) {
  const v = loopVar.replace(/[^\w]/g, "");
  const elem = `(?:${inputVarGroup}\\s*\\[\\s*${v}\\s*\\]|\\*\\s*\\([^()]*\\)\\s*\\(\\s*${inputVarGroup}\\s*\\+\\s*(?:\\([^()]*\\)\\s*)?${v}\\s*\\))`;
  const touchesInput = new RegExp(elem).test(body);
  const ops = [];
  if (
    /<<\s*(?:0x[0-9a-fA-F]+|\d+)[^;]*\|[^;]*>>|>>\s*(?:0x[0-9a-fA-F]+|\d+)[^;]*\|[^;]*<</.test(
      body,
    )
  )
    ops.push("rotate");
  else if (/<<|>>/.test(body)) ops.push("shift");
  if (
    /[\w)\]]\s*\*\s*(?:0x[0-9a-fA-F]+|\d+)\b|\b(?:0x[0-9a-fA-F]+|\d+)\s*\*\s*[\w(]/.test(
      body,
    )
  )
    ops.push("multiply");
  if (
    /[\w)\]]\s*%\s*[\w(]/.test(body) &&
    !new RegExp(`\\[\\s*${v}\\s*%`).test(body)
  )
    ops.push("modulo");
  if (
    new RegExp(`\\b[A-Za-z_]\\w*\\s*\\[[^\\]]*${inputVarGroup}\\s*\\[`).test(
      body,
    )
  )
    ops.push("sbox_lookup");
  if (
    new RegExp(`\\[\\s*${v}\\s*[-+]\\s*\\d+\\s*\\]`).test(body) ||
    loopCarriedVars(body, v).length
  )
    ops.push("chained_state");
  if (/\^/.test(body)) ops.push("xor");
  if (/[\w)\]]\s*[+-]\s*[\w(]/.test(body)) ops.push("add");
  const nonLinear = ops.some((o) =>
    [
      "rotate",
      "shift",
      "multiply",
      "modulo",
      "sbox_lookup",
      "chained_state",
    ].includes(o),
  );
  const tm =
    body.match(
      new RegExp(`(?:==|!=)\\s*([A-Za-z_]\\w*)\\s*\\[\\s*${v}\\s*\\]`),
    ) ||
    body.match(
      new RegExp(`\\b([A-Za-z_]\\w*)\\s*\\[\\s*${v}\\s*\\]\\s*(?:==|!=)`),
    );
  const targetTable =
    tm && !new RegExp(`^${inputVarGroup}$`).test(tm[1]) ? tm[1] : null;
  return { touchesInput, ops, nonLinear, targetTable };
}

/** Render extracted constraints as an indented Python block for solve-z3.py.tmpl. */
export function renderConstraintBlock(constraints) {
  return constraints
    .map((c) => {
      const code = c.code
        .split("\n")
        .map((line) => (line.startsWith("    ") ? line : `    ${line}`))
        .join("\n");
      const comment = String(c.comment).replace(/[\r\n]+/g, " ");
      return `    # ${comment}\n${code}`;
    })
    .join("\n\n");
}

/** Fill solve-z3.py.tmpl from an extraction result. */
export function renderSolverScript(template, extraction, prefix = "") {
  const block = extraction.constraints.length
    ? renderConstraintBlock(extraction.constraints)
    : "    # (Add custom constraints here e.g. s.add(flag[0] ^ 0x42 == 0x13))";
  return template
    .replace("{{FLAG_LEN}}", String(extraction.flagLength))
    .replace("{{PREFIX}}", prefix)
    .replace("{{CONSTRAINTS}}", () => block);
}
