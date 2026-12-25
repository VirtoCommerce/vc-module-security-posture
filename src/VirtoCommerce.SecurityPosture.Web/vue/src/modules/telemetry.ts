// Task telemetry for the emulator (Security › Lab): while a task runs, every click in the Backoffice is recorded, so the
// Lab can show clicks and seconds per task, per iteration and per device, against the persona's click budget.
// Nothing is recorded when no task runs.
import { api } from "./api";

const KEY = "securityPosture.task";

export interface RunningTask {
  sessionId: string;
  taskId: string;
  iteration: string;
  scenarioId?: string;
  device: "desktop" | "phone";
  startedAt: number;
  clicks: number;
}

let listening = false;
let buffer: unknown[] = [];
let flushTimer: number | undefined;

function readTask(): RunningTask | undefined {
  try {
    const raw = sessionStorage.getItem(KEY);
    return raw ? (JSON.parse(raw) as RunningTask) : undefined;
  } catch {
    return undefined;
  }
}

function writeTask(task: RunningTask | undefined) {
  try {
    if (task) sessionStorage.setItem(KEY, JSON.stringify(task));
    else sessionStorage.removeItem(KEY);
  } catch {
    // storage blocked: telemetry is best effort
  }
  window.dispatchEvent(new CustomEvent("security-posture:task", { detail: task }));
}

function push(type: string, target: string, task: RunningTask) {
  buffer.push({
    sessionId: task.sessionId,
    taskId: task.taskId,
    iteration: task.iteration,
    scenarioId: task.scenarioId,
    device: task.device,
    channel: "ui",
    type,
    target,
    createdDate: new Date().toISOString(),
  });
  window.clearTimeout(flushTimer);
  flushTimer = window.setTimeout(flush, 800);
}

async function flush() {
  if (!buffer.length) return;
  const events = buffer;
  buffer = [];
  try {
    await api.uxEvents(events);
  } catch {
    // metrics never break the UI
  }
}

function describe(element: Element | null): string | undefined {
  const target = element?.closest("button, a, [role='button'], [role='tab'], tr, .sp-click, input[type='checkbox'], select, .vc-select");
  if (!target) return undefined;
  if (target.closest("[data-sp-ignore]")) return undefined;
  const text = (target.getAttribute("aria-label") || target.textContent || target.tagName).replace(/\s+/g, " ").trim();
  return text.slice(0, 120);
}

function onClick(event: MouseEvent) {
  const task = readTask();
  if (!task) return;
  const target = describe(event.target as Element);
  if (!target) return;
  task.clicks += 1;
  writeTask(task);
  push("click", target, task);
}

export function startListening() {
  if (listening) return;
  listening = true;
  document.addEventListener("click", onClick, true);
}

export function currentTask(): RunningTask | undefined {
  return readTask();
}

export function startTask(taskId: string, iteration: string, scenarioId?: string) {
  const device: "desktop" | "phone" = window.matchMedia("(max-width: 1023px)").matches ? "phone" : "desktop";
  const task: RunningTask = {
    sessionId: `${taskId}-${Date.now().toString(36)}`,
    taskId,
    iteration,
    scenarioId,
    device,
    startedAt: Date.now(),
    clicks: 0,
  };
  writeTask(task);
  push("task-start", taskId, task);
  return task;
}

export async function endTask() {
  const task = readTask();
  if (!task) return undefined;
  push("task-end", task.taskId, task);
  writeTask(undefined);
  await flush();
  return task;
}

/** Records MCP usage typed in the Lab: the prompts written and the tool calls the agent made. */
export async function recordMcpRun(taskId: string, iteration: string, scenarioId: string | undefined, prompts: number, toolCalls: string[]) {
  const sessionId = `${taskId}-mcp-${Date.now().toString(36)}`;
  const base = { sessionId, taskId, iteration, scenarioId, device: "agent", channel: "mcp" };
  const now = Date.now();
  const events = [
    { ...base, type: "task-start", target: taskId, createdDate: new Date(now).toISOString() },
    ...Array.from({ length: prompts }, (_, i) => ({ ...base, type: "prompt", target: `prompt ${i + 1}`, createdDate: new Date(now + i + 1).toISOString() })),
    ...toolCalls.map((tool, i) => ({ ...base, type: "tool-call", target: tool, createdDate: new Date(now + prompts + i + 1).toISOString() })),
    { ...base, type: "task-end", target: taskId, createdDate: new Date(now + prompts + toolCalls.length + 2).toISOString() },
  ];
  await api.uxEvents(events);
}
