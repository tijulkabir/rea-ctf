/**
 * REA // Call Graph Renderer
 * Formats procedure call relationships into Mermaid and Graphviz DOT formats.
 */

export function renderCallGraph(nodes, format = "mermaid") {
  if (!nodes || nodes.length === 0) {
    return format === "mermaid"
      ? 'flowchart TD\n    empty["No call graph nodes"]'
      : 'digraph G {\n    "No nodes";\n}';
  }

  if (format === "dot") {
    const lines = [
      "digraph CallGraph {",
      "    rankdir=LR;",
      '    node [shape=box, style=rounded, fontname="Helvetica"];',
    ];
    for (const node of nodes) {
      const from = node.caller || node.name || node.from;
      const to = node.callee || node.target || node.to;
      if (from && to) {
        lines.push(`    "${from}" -> "${to}";`);
      }
    }
    lines.push("}");
    return lines.join("\n");
  }

  // Mermaid
  const lines = ["```mermaid", "flowchart TD"];
  const seenEdges = new Set();
  for (const node of nodes) {
    const from = (node.caller || node.name || node.from || "").replace(
      /[^a-zA-Z0-9_]/g,
      "_",
    );
    const to = (node.callee || node.target || node.to || "").replace(
      /[^a-zA-Z0-9_]/g,
      "_",
    );
    if (from && to) {
      const edge = `${from} --> ${to}`;
      if (!seenEdges.has(edge)) {
        seenEdges.add(edge);
        lines.push(`    ${edge}`);
      }
    }
  }
  lines.push("```");
  return lines.join("\n");
}
