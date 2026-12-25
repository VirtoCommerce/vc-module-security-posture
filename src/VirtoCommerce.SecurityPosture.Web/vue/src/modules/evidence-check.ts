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

// One pattern per kind of token, tried in this order at the current position (sticky), after any whitespace.
const SPACE = /\s*/y;
const SYMBOL = /&&|\|\||[=!<>]=|[<>!()[\],]/y;
const STRING = /"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/y;
const NUMBER = /-?\d+(?:\.\d+)?/y;
const WORD = /[A-Za-z_]\w*(?:\.[A-Za-z_]\w*|\["[^"]*"\])*/y;
const OPERATORS = ["&&", "||", "==", "!=", "<=", ">=", "<", ">", "!"];
const COMPARISONS = ["==", "!=", "<=", ">=", "<", ">"];

function matchAt(re: RegExp, text: string, at: number): string | undefined {
  re.lastIndex = at;
  return re.exec(text)?.[0];
}

function wordToken(word: string): Token {
  if (word === "true" || word === "false") return { kind: "lit", text: word, value: word === "true" };
  if (word === "in") return { kind: "op", text: "in" };
  return { kind: "path", text: word.replace(/\["([^"]*)"\]/g, ".$1") };
}

/** the token at the position and how many characters it takes; undefined where no token starts */
function tokenAt(cel: string, at: number): { token: Token; length: number } | undefined {
  const symbol = matchAt(SYMBOL, cel, at);
  if (symbol) return { token: { kind: OPERATORS.includes(symbol) ? "op" : "punct", text: symbol }, length: symbol.length };
  const string = matchAt(STRING, cel, at);
  if (string) return { token: { kind: "lit", text: string, value: string.slice(1, -1) }, length: string.length };
  const number = matchAt(NUMBER, cel, at);
  if (number) return { token: { kind: "lit", text: number, value: Number(number) }, length: number.length };
  const word = matchAt(WORD, cel, at);
  if (word) return { token: wordToken(word), length: word.length };
  return undefined;
}

function tokenize(cel: string): Token[] {
  const out: Token[] = [];
  let at = 0;
  // stops at the end or at the first character no token starts with
  while (at < cel.length) {
    at += matchAt(SPACE, cel, at)?.length ?? 0;
    const next = tokenAt(cel, at);
    if (!next) break;
    out.push(next.token);
    at += next.length;
  }
  return out;
}

const isComparison = (tok?: Token): boolean => tok?.kind === "op" && COMPARISONS.includes(tok.text);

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
    if (isSizeCall(tok)) {
      sizeTerm(neg);
      return;
    }
    if (isLiteralIn(tok)) {
      i += 3;
      result.set(tokens[i - 1].text, { op: "in", value: tok.value, negated: neg });
      return;
    }
    if (tok.kind === "path") {
      take();
      pathTerm(tok, neg);
      return;
    }
    take();
  }
  // size(path) <op> number
  function isSizeCall(tok: Token): boolean {
    return tok.kind === "path" && tok.text === "size" && tokens[i + 1]?.text === "(" && tokens[i + 2]?.kind === "path" && tokens[i + 3]?.text === ")";
  }
  function sizeTerm(neg: boolean): void {
    const path = tokens[i + 2].text;
    i += 4;
    const op = peek();
    if (isComparison(op) && tokens[i + 1]?.kind === "lit") {
      take();
      result.set(path, { op: op.text as Op, value: take().value, negated: neg, size: true });
    }
  }
  // "x" in path
  function isLiteralIn(tok: Token): boolean {
    return tok.kind === "lit" && tokens[i + 1]?.text === "in" && tokens[i + 2]?.kind === "path";
  }
  // after the path: a call, a comparison, `in`, or nothing (the path itself must be true)
  function pathTerm(path: Token, neg: boolean): void {
    const op = peek();
    if (op?.text === "(") {
      skipGroup(); // a function or macro call
      return;
    }
    if (isComparison(op)) {
      take();
      comparedTo(path, op, neg);
      return;
    }
    if (op?.text === "in") {
      take();
      if (peek()?.text === "[") skipGroup();
      else take();
      return;
    }
    result.set(path.text, { op: "truthy", negated: neg });
  }
  function comparedTo(path: Token, op: Token, neg: boolean): void {
    const right = peek();
    if (right?.kind === "lit") {
      take();
      result.set(path.text, { op: op.text as Op, value: right.value, negated: neg });
    } else if (right?.text === "[" || right?.text === "(") skipGroup();
    else take(); // params.x and other paths: unknown at the client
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
  if (ok === undefined) return undefined;
  return e.negated ? !ok : ok;
}

const yes = () => t("SECURITY_POSTURE.FORMAT.YES");
const no = () => t("SECURITY_POSTURE.FORMAT.NO");

function show(v: unknown): string {
  if (typeof v === "boolean") return v ? yes() : no();
  return String(v);
}

// a negated comparison is the opposite comparison
const FLIP: Record<string, string> = { "==": "!=", "!=": "==", "<=": ">", ">=": "<", "<": ">=", ">": "<=" };
const SYMBOLS: Record<string, string> = { "<=": "≤", ">=": "≥", "<": "<", ">": ">" };

function containsText(e: Expectation): string {
  const values = { value: show(e.value) };
  return e.negated ? t("SECURITY_POSTURE.FINDING.EXPECT_NOT_CONTAINS", values) : t("SECURITY_POSTURE.FINDING.EXPECT_CONTAINS", values);
}

function equalsText(e: Expectation): string {
  if (typeof e.value === "boolean") return show(e.value);
  return e.size ? t("SECURITY_POSTURE.FINDING.EXPECT_ITEMS", { count: e.value as number }) : show(e.value);
}

function notEqualsText(e: Expectation): string {
  if (typeof e.value === "boolean") return show(!e.value);
  return t("SECURITY_POSTURE.FINDING.EXPECT_NOT", { value: show(e.value) });
}

/** the expectation in words: "no", "≤ 10", "not 200", "at least 1" */
export function expectedText(e: Expectation): string {
  if (e.op === "truthy") return e.negated ? no() : yes();
  if (e.op === "in") return containsText(e);
  const op = e.negated ? FLIP[e.op] : e.op;
  if (op === "==") return equalsText(e);
  if (op === "!=") return notEqualsText(e);
  const suffix = e.size ? " " + t("SECURITY_POSTURE.FINDING.EXPECT_ITEMS_SUFFIX") : "";
  return `${SYMBOLS[op]} ${show(e.value)}${suffix}`;
}

// numbers stay, short words are acronyms, longer ones are capitalized
function frameworkWord(p: string): string {
  if (/^\d/.test(p)) return p;
  return p.length <= 5 ? p.toUpperCase() : p[0].toUpperCase() + p.slice(1);
}

/** "pci-dss-4.0.1" → "PCI DSS 4.0.1" */
export function frameworkLabel(id: string): string {
  return id
    .split("-")
    .map(frameworkWord)
    .join(" ");
}
