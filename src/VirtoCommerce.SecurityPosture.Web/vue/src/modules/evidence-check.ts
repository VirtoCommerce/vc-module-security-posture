// "Got / expected" for a finding's evidence, read from the control's CEL. Only the simple terms are understood:
// `path`, `!path`, `path <op> literal`, `"x" in path` and `size(path) <op> n`, joined by &&, || and parentheses.
// Anything else (macros, functions, params) is skipped: the row then shows the value without an expectation.
import { t } from "./i18n";

export type Op = "==" | "!=" | "<=" | ">=" | "<" | ">" | "in" | "truthy";

export interface Expectation {
  op: Op;
  value?: unknown;
  /** inside an odd number of negations: the term must be false */
  negated: boolean;
  /** compares the length of a collection, written as "N items" in the evidence */
  size?: boolean;
}

type Token = { kind: "op" | "path" | "lit" | "punct"; text: string; value?: unknown };

function tokenize(cel: string): Token[] {
  const out: Token[] = [];
  const re = /\s*(?:(&&|\|\||==|!=|<=|>=|<|>|!|\(|\)|\[|\]|,)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|(-?\d+(?:\.\d+)?)|([A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*|\["[^"]*"\])*))/y;
  let m: RegExpExecArray | null;
  re.lastIndex = 0;
  while (re.lastIndex < cel.length && (m = re.exec(cel))) {
    if (m[1]) out.push({ kind: ["&&", "||", "==", "!=", "<=", ">=", "<", ">", "!"].includes(m[1]) ? "op" : "punct", text: m[1] });
    else if (m[2]) out.push({ kind: "lit", text: m[2], value: m[2].slice(1, -1) });
    else if (m[3]) out.push({ kind: "lit", text: m[3], value: Number(m[3]) });
    else if (m[4]) {
      const word = m[4];
      if (word === "true" || word === "false") out.push({ kind: "lit", text: word, value: word === "true" });
      else if (word === "in") out.push({ kind: "op", text: "in" });
      else out.push({ kind: "path", text: word.replace(/\["([^"]*)"\]/g, ".$1") });
    }
    if (!m[0]) break;
  }
  return out;
}

/** reads the terms of a CEL expression; returns path → expectation for the terms it understands */
export function expectationsFromCel(cel?: string): Map<string, Expectation> {
  const result = new Map<string, Expectation>();
  if (!cel) return result;
  const tokens = tokenize(cel);
  let i = 0;
  const peek = () => tokens[i];
  const take = () => tokens[i++];

  function orExpr(neg: boolean): void {
    andExpr(neg);
    while (peek()?.text === "||") {
      take();
      andExpr(neg);
    }
  }
  function andExpr(neg: boolean): void {
    unary(neg);
    while (peek()?.text === "&&") {
      take();
      unary(neg);
    }
  }
  function unary(neg: boolean): void {
    if (peek()?.text === "!") {
      take();
      unary(!neg);
      return;
    }
    primary(neg);
  }
  function skipGroup() {
    // skips a balanced ( ... ) or [ ... ] the parser doesn't read
    let depth = 0;
    do {
      const tok = take();
      if (!tok) return;
      if (tok.text === "(" || tok.text === "[") depth++;
      if (tok.text === ")" || tok.text === "]") depth--;
    } while (depth > 0);
  }
  function primary(neg: boolean): void {
    const tok = peek();
    if (!tok) return;
    if (tok.text === "(") {
      take();
      orExpr(neg);
      if (peek()?.text === ")") take();
      return;
    }
    // size(path) <op> number
    if (tok.kind === "path" && tok.text === "size" && tokens[i + 1]?.text === "(" && tokens[i + 2]?.kind === "path" && tokens[i + 3]?.text === ")") {
      const path = tokens[i + 2].text;
      i += 4;
      const op = peek();
      if (op?.kind === "op" && ["==", "!=", "<=", ">=", "<", ">"].includes(op.text) && tokens[i + 1]?.kind === "lit") {
        take();
        result.set(path, { op: op.text as Op, value: take().value, negated: neg, size: true });
      }
      return;
    }
    // "x" in path
    if (tok.kind === "lit" && tokens[i + 1]?.text === "in" && tokens[i + 2]?.kind === "path") {
      i += 3;
      result.set(tokens[i - 1].text, { op: "in", value: tok.value, negated: neg });
      return;
    }
    if (tok.kind === "path") {
      take();
      if (peek()?.text === "(") {
        skipGroup(); // a function or macro call
        return;
      }
      const op = peek();
      if (op?.kind === "op" && ["==", "!=", "<=", ">=", "<", ">"].includes(op.text)) {
        take();
        const right = peek();
        if (right?.kind === "lit") {
          take();
          result.set(tok.text, { op: op.text as Op, value: right.value, negated: neg });
        } else if (right?.text === "[" || right?.text === "(") skipGroup();
        else take(); // params.x and other paths: unknown at the client
        return;
      }
      if (op?.text === "in") {
        take();
        if (peek()?.text === "[") skipGroup();
        else take();
        return;
      }
      result.set(tok.text, { op: "truthy", negated: neg });
      return;
    }
    take();
  }

  try {
    while (i < tokens.length) {
      const before = i;
      orExpr(false);
      if (i === before) take();
    }
  } catch {
    // an expression this reader can't follow: no expectations
  }
  return result;
}

function sizeOf(value: unknown): number | undefined {
  if (Array.isArray(value)) return value.length;
  const m = typeof value === "string" ? /^(\d+) items?$/.exec(value) : null;
  return m ? Number(m[1]) : undefined;
}

/** whether the observed value meets the expectation; undefined when it can't be told */
export function meets(value: unknown, e: Expectation): boolean | undefined {
  let ok: boolean | undefined;
  const actual = e.size ? sizeOf(value) : value;
  if (actual === undefined) return undefined;
  switch (e.op) {
    case "truthy":
      ok = !!actual;
      break;
    case "==":
      ok = actual === e.value;
      break;
    case "!=":
      ok = actual !== e.value;
      break;
    case "<=":
      ok = typeof actual === "number" && actual <= (e.value as number);
      break;
    case ">=":
      ok = typeof actual === "number" && actual >= (e.value as number);
      break;
    case "<":
      ok = typeof actual === "number" && actual < (e.value as number);
      break;
    case ">":
      ok = typeof actual === "number" && actual > (e.value as number);
      break;
    case "in":
      ok = Array.isArray(actual) ? actual.includes(e.value) : undefined;
      break;
  }
  return ok === undefined ? undefined : e.negated ? !ok : ok;
}

const yes = () => t("SECURITY_POSTURE.FORMAT.YES");
const no = () => t("SECURITY_POSTURE.FORMAT.NO");

/** the expectation in words: "no", "≤ 10", "not 200", "at least 1" */
export function expectedText(e: Expectation): string {
  const show = (v: unknown) => (typeof v === "boolean" ? (v ? yes() : no()) : String(v));
  if (e.op === "truthy") return e.negated ? no() : yes();
  if (e.op === "in") return e.negated ? t("SECURITY_POSTURE.FINDING.EXPECT_NOT_CONTAINS", { value: show(e.value) }) : t("SECURITY_POSTURE.FINDING.EXPECT_CONTAINS", { value: show(e.value) });
  // a negated comparison is the opposite comparison
  const flip: Record<string, string> = { "==": "!=", "!=": "==", "<=": ">", ">=": "<", "<": ">=", ">": "<=" };
  const op = e.negated ? flip[e.op] : e.op;
  if (op === "==") {
    if (typeof e.value === "boolean") return show(e.value);
    return e.size ? t("SECURITY_POSTURE.FINDING.EXPECT_ITEMS", { count: e.value as number }) : show(e.value);
  }
  if (op === "!=") {
    if (typeof e.value === "boolean") return show(!e.value);
    return t("SECURITY_POSTURE.FINDING.EXPECT_NOT", { value: show(e.value) });
  }
  const symbol: Record<string, string> = { "<=": "≤", ">=": "≥", "<": "<", ">": ">" };
  return `${symbol[op]} ${show(e.value)}${e.size ? ` ${t("SECURITY_POSTURE.FINDING.EXPECT_ITEMS_SUFFIX")}` : ""}`;
}

/** "pci-dss-4.0.1" → "PCI DSS 4.0.1" */
export function frameworkLabel(id: string): string {
  return id
    .split("-")
    .map((p) => (/^\d/.test(p) ? p : p.length <= 5 ? p.toUpperCase() : p[0].toUpperCase() + p.slice(1)))
    .join(" ");
}
