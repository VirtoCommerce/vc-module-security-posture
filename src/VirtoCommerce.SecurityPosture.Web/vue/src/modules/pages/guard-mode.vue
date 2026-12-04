<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.GUARD.MODES')"
    :subtitle="subtitle"
    :toolbar-items="toolbar"
    :loading="loading"
    width="50%"
  >
    <VcContainer>
      <div class="sp-page sp-guard">
        <VcBanner
          v-if="loadError"
          variant="danger"
          icon="lucide-circle-alert"
        >
          {{ t("SECURITY_POSTURE.GUARD.LOAD_FAILED", { error: loadError }) }}
          <button
            type="button"
            class="sp-link"
            @click="load"
          >
            {{ t("SECURITY_POSTURE.OVERVIEW.TRY_AGAIN") }}
          </button>
        </VcBanner>

        <section
          v-if="status"
          class="sp-panel"
          data-tour="guard-levels"
        >
          <p class="sp-note">{{ canManage ? t("SECURITY_POSTURE.GUARD.MODES_HINT") : t("SECURITY_POSTURE.GUARD.MODES_HINT_READ_ONLY") }}</p>
          <div
            class="sp-guard-levels"
            role="radiogroup"
            :aria-label="t('SECURITY_POSTURE.GUARD.MODES')"
          >
            <button
              v-for="m in GUARD_MODES"
              :key="m"
              type="button"
              role="radio"
              class="sp-guard-level"
              :class="[`sp-guard-level--${m}`, { 'sp-guard-level--current': m === currentMode, 'sp-guard-level--chosen': m === shown }]"
              :aria-checked="m === shown"
              @click="select(m)"
            >
              <span class="sp-guard-level__head">
                <VcIcon
                  :icon="MODE_ICONS[m]"
                  size="s"
                />
                <span class="sp-guard-level__name">{{ modeName(m) }}</span>
                <VcIcon
                  v-if="m === shown && m !== currentMode"
                  icon="lucide-eye"
                  size="s"
                  class="sp-guard-level__preview"
                />
              </span>
              <span class="sp-guard-level__text">{{ modeText(m) }}</span>
              <span class="sp-guard-level__tags">
                <span
                  v-if="m === currentMode"
                  class="sp-guard-level__tag"
                  >{{ t("SECURITY_POSTURE.GUARD.CURRENT") }}</span
                >
                <span
                  v-if="m === CUSTOM_MODE && customOn"
                  class="sp-guard-level__tag sp-guard-level__tag--muted"
                  >{{ t("SECURITY_POSTURE.GUARD.CUSTOM_CHANGED", { count: customChangedCount }) }}</span
                >
                <span
                  v-if="requestedTag(m)"
                  class="sp-guard-level__tag sp-guard-level__tag--pending"
                  >{{ t("SECURITY_POSTURE.GUARD.REQUESTED_TAG", { number: requestedTag(m) }) }}</span
                >
              </span>
            </button>
          </div>

          <!-- What the selected mode does -->
          <div
            class="sp-gp"
            :class="{ 'sp-gp--danger': shown === 3 }"
            aria-live="polite"
          >
            <header class="sp-gp__header">
              <h4>{{ t("SECURITY_POSTURE.GUARD.PREVIEW_TITLE", { mode: modeName(shown) }) }}</h4>
              <span
                v-if="shown === currentMode"
                class="sp-tag sp-tag--success"
                >{{ t("SECURITY_POSTURE.GUARD.PREVIEW_IN_FORCE") }}</span
              >
            </header>

            <div class="sp-gp__facts">
              <div class="sp-gp__counts">
                <span
                  v-for="c in previewCounts"
                  :key="c.action"
                  class="sp-gp__count"
                  :class="`sp-act--${c.action}`"
                  ><b>{{ c.count }}</b> {{ c.label }}</span
                >
              </div>
              <dl class="sp-gp__kv">
                <dt>{{ t("SECURITY_POSTURE.GUARD.PREVIEW_RATE_LIMITS") }}</dt>
                <dd>{{ shown === 2 || shown === 3 ? t("SECURITY_POSTURE.GUARD.PREVIEW_RATE_ON") : t("SECURITY_POSTURE.GUARD.PREVIEW_RATE_OFF") }}</dd>
                <dt>{{ t("SECURITY_POSTURE.GUARD.PREVIEW_SIGN_IN") }}</dt>
                <dd>
                  {{
                    shown === 3
                      ? t("SECURITY_POSTURE.GUARD.PREVIEW_SIGN_IN_BREAK_GLASS", { users: status.breakGlassUsers.join(", ") || t("SECURITY_POSTURE.GUARD.NONE") })
                      : t("SECURITY_POSTURE.GUARD.PREVIEW_SIGN_IN_ALL")
                  }}
                </dd>
              </dl>
            </div>
            <p
              v-if="shown === 3"
              class="sp-note"
            >
              {{ t("SECURITY_POSTURE.GUARD.PREVIEW_LOCKDOWN_ALL") }}
            </p>

            <!-- Compared with now: which rules would do something else -->
            <div
              v-if="shown !== currentMode && shown !== CUSTOM_MODE"
              class="sp-gp__compare"
            >
              <h5>{{ t("SECURITY_POSTURE.GUARD.COMPARED_TITLE") }}</h5>
              <ul
                v-if="previewChanges.length"
                class="sp-gp__changes"
              >
                <li
                  v-for="c in previewChanges"
                  :key="c.id"
                >
                  <span class="sp-gp__rule">
                    <b>{{ c.title }}</b>
                    <span class="sp-note">{{ c.id }}</span>
                  </span>
                  <span class="sp-gp__fromto">
                    <span
                      class="sp-act"
                      :class="`sp-act--${c.from}`"
                      >{{ actionShort(c.from) }}</span
                    >
                    <span aria-hidden="true">→</span>
                    <span
                      class="sp-act"
                      :class="`sp-act--${c.to}`"
                      >{{ actionShort(c.to) }}</span
                    >
                    <span
                      class="sp-gp__dir"
                      :class="c.stronger ? 'sp-gp__dir--up' : 'sp-gp__dir--down'"
                      >{{ c.stronger ? t("SECURITY_POSTURE.GUARD.STRONGER") : t("SECURITY_POSTURE.GUARD.WEAKER") }}</span
                    >
                  </span>
                </li>
              </ul>
              <p
                v-else
                class="sp-note"
              >
                {{ t("SECURITY_POSTURE.GUARD.COMPARED_NONE") }}
              </p>
              <p
                v-if="previewChanges.length"
                class="sp-note"
              >
                {{ t("SECURITY_POSTURE.GUARD.COMPARED_WEEK", { count: previewMatched }) }}
              </p>
              <button
                type="button"
                class="sp-link"
                @click="openRules([currentMode, shown])"
              >
                {{ t("SECURITY_POSTURE.GUARD.COMPARE_ALL_RULES") }}
              </button>
            </div>

            <!-- Custom: what each rule does -->
            <div
              v-if="shown === CUSTOM_MODE"
              class="sp-gc"
            >
              <h5>{{ t("SECURITY_POSTURE.GUARD.CUSTOM_EDITOR") }}</h5>
              <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.CUSTOM_EDITOR_HINT") }}</p>
              <div class="sp-scroll">
                <table class="sp-table sp-gc__table">
                  <thead>
                    <tr>
                      <th>{{ t("SECURITY_POSTURE.GUARD.COL_RULE") }}</th>
                      <th class="sp-gc__ref">{{ t("SECURITY_POSTURE.GUARD.COL_GUARDED") }}</th>
                      <th>{{ t("SECURITY_POSTURE.GUARD.COL_CUSTOM") }}</th>
                      <th class="sp-gc__week num">{{ t("SECURITY_POSTURE.GUARD.COL_WEEK") }}</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr
                      v-for="r in editorRows"
                      :key="r.id"
                      :class="{ 'sp-gc__row--changed': r.changed, 'sp-gc__row--weaker': r.weaker }"
                    >
                      <td>
                        <span class="sp-gc__rule">
                          <b>{{ r.rule.title }}</b>
                          <span class="sp-note"
                            >{{ r.id }}<template v-if="r.rule.severity"> · {{ r.rule.severity }}</template
                            ><span class="sp-gc__ref-inline"> · {{ t("SECURITY_POSTURE.GUARD.GUARDED_INLINE", { action: actionShort(r.guarded) }) }}</span></span
                          >
                          <span
                            v-if="r.changed"
                            class="sp-tags"
                          >
                            <span
                              v-if="r.weaker"
                              class="sp-tag sp-tag--warn"
                              >{{ t("SECURITY_POSTURE.GUARD.ROW_NEEDS_APPROVAL") }}</span
                            >
                            <span
                              v-else
                              class="sp-tag"
                              >{{ t("SECURITY_POSTURE.GUARD.ROW_CHANGED") }}</span
                            >
                          </span>
                        </span>
                      </td>
                      <td class="sp-gc__ref">
                        <span
                          class="sp-act"
                          :class="`sp-act--${r.guarded}`"
                          >{{ actionShort(r.guarded) }}</span
                        >
                      </td>
                      <td>
                        <select
                          class="sp-gc__select"
                          :class="`sp-act--${r.action}`"
                          :value="r.action"
                          :disabled="!canManage || busy === 'custom'"
                          :aria-label="t('SECURITY_POSTURE.GUARD.CUSTOM_SELECT_LABEL', { rule: r.rule.title })"
                          @change="setDraft(r.id, ($event.target as HTMLSelectElement).value as GuardAction)"
                        >
                          <option
                            v-if="r.action === 'Allow'"
                            value="Allow"
                            disabled
                          >
                            {{ actionShort("Allow") }}
                          </option>
                          <option
                            v-for="a in CUSTOM_ACTIONS"
                            :key="a"
                            :value="a"
                          >
                            {{ actionShort(a) }}
                          </option>
                        </select>
                      </td>
                      <td class="sp-gc__week num">{{ r.week }}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            <!-- What happens next -->
            <div class="sp-gp__act">
              <VcBanner
                v-if="outcome"
                :variant="outcome.tone"
                :icon="outcome.tone === 'danger' ? 'lucide-circle-alert' : outcome.tone === 'info' ? 'lucide-hourglass' : 'lucide-circle-check'"
              >
                {{ outcome.text }}
                <button
                  v-if="outcome.approvals"
                  type="button"
                  class="sp-link"
                  @click="openApprovals"
                >
                  {{ t("SECURITY_POSTURE.GUARD.OPEN_APPROVALS") }}
                </button>
              </VcBanner>

              <div
                v-if="shownPending"
                class="sp-gp__pending"
              >
                <VcIcon
                  icon="lucide-hourglass"
                  size="s"
                />
                <span>
                  {{
                    t("SECURITY_POSTURE.GUARD.PENDING_LINE", {
                      number: shownPending.number,
                      summary: pendingSummary(shownPending),
                      user: shownPending.requestedBy,
                      when: relative(shownPending.createdDate),
                    })
                  }}
                </span>
                <button
                  type="button"
                  class="sp-link"
                  @click="openApprovals"
                >
                  {{ t("SECURITY_POSTURE.GUARD.OPEN_APPROVALS") }}
                </button>
              </div>

              <p
                v-if="!canManage"
                class="sp-note"
              >
                {{ t("SECURITY_POSTURE.GUARD.LEVELS_READ_ONLY") }}
              </p>

              <!-- Custom: save, reset, off -->
              <template v-else-if="shown === CUSTOM_MODE">
                <p
                  v-if="customWeaker"
                  class="sp-gp__second"
                >
                  <VcIcon
                    icon="lucide-users"
                    size="s"
                  />
                  {{ customWeakerText }}
                </p>
                <p
                  v-else-if="customDirty"
                  class="sp-note"
                >
                  {{ t("SECURITY_POSTURE.GUARD.APPLIES_AT_ONCE") }}
                </p>
                <VcInput
                  v-if="customWeaker"
                  v-model="comment"
                  :label="t('SECURITY_POSTURE.GUARD.COMMENT')"
                  :placeholder="t('SECURITY_POSTURE.GUARD.LOWER_COMMENT_PLACEHOLDER')"
                />
                <div class="sp-actions">
                  <VcButton
                    :icon="customWeaker ? 'lucide-send' : 'lucide-save'"
                    :loading="busy === 'custom'"
                    :disabled="!!busy || (customOn && !customDirty)"
                    @click="saveCustom"
                    >{{ customWeaker ? t("SECURITY_POSTURE.GUARD.ASK_SAVE_CUSTOM") : t("SECURITY_POSTURE.GUARD.SAVE_CUSTOM") }}</VcButton
                  >
                  <VcButton
                    variant="outline"
                    icon="lucide-rotate-ccw"
                    :disabled="!!busy || draftIsGuarded"
                    @click="resetDraft"
                    >{{ t("SECURITY_POSTURE.GUARD.RESET_TO_GUARDED") }}</VcButton
                  >
                  <VcButton
                    v-if="customOn"
                    variant="ghost"
                    icon="lucide-power-off"
                    :loading="busy === 'off'"
                    :disabled="!!busy"
                    @click="turnCustomOff"
                    >{{ t("SECURITY_POSTURE.GUARD.TURN_CUSTOM_OFF") }}</VcButton
                  >
                </div>
              </template>

              <p
                v-else-if="shown === currentMode"
                class="sp-note"
              >
                {{ t("SECURITY_POSTURE.GUARD.PREVIEW_IN_FORCE_NOTE") }}
              </p>

              <!-- Lockdown: hours, a comment and a warning -->
              <template v-else-if="shown === 3">
                <VcBanner
                  variant="danger"
                  icon="lucide-octagon-alert"
                >
                  {{ t("SECURITY_POSTURE.GUARD.LOCKDOWN_WARNING", { users: status.breakGlassUsers.join(", ") || t("SECURITY_POSTURE.GUARD.NONE") }) }}
                </VcBanner>
                <div class="sp-gp__fields">
                  <VcInput
                    v-model="hours"
                    type="number"
                    :label="t('SECURITY_POSTURE.GUARD.LOCKDOWN_HOURS')"
                    :hint="t('SECURITY_POSTURE.GUARD.LOCKDOWN_HOURS_HINT')"
                  />
                  <VcInput
                    v-model="comment"
                    :label="t('SECURITY_POSTURE.GUARD.COMMENT')"
                    :placeholder="t('SECURITY_POSTURE.GUARD.LOCKDOWN_COMMENT_PLACEHOLDER')"
                  />
                </div>
                <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.LOCKDOWN_ENDS", { date: lockdownEndPreview }) }}</p>
                <div class="sp-actions">
                  <VcButton
                    variant="danger"
                    icon="lucide-lock"
                    :disabled="!validHours || noBreakGlass || !!busy"
                    :loading="busy === 'level'"
                    @click="applyLevel(3)"
                    >{{ t("SECURITY_POSTURE.GUARD.SWITCH_TO", { mode: modeName(3) }) }}</VcButton
                  >
                </div>
                <p
                  v-if="noBreakGlass"
                  class="sp-guard-missing"
                >
                  {{ t("SECURITY_POSTURE.GUARD.NO_BREAK_GLASS_SHORT") }}
                </p>
              </template>

              <!-- Weaker: a second person approves (a break-glass account may leave lockdown alone) -->
              <template v-else-if="weaker(shown)">
                <template v-if="lowersAtOnce || !pendingLevel">
                  <p
                    v-if="lowersAtOnce"
                    class="sp-note"
                  >
                    {{ t("SECURITY_POSTURE.GUARD.LOWER_BREAK_GLASS") }}
                  </p>
                  <p
                    v-else
                    class="sp-gp__second"
                  >
                    <VcIcon
                      icon="lucide-users"
                      size="s"
                    />
                    {{ t("SECURITY_POSTURE.GUARD.SECOND_PERSON") }}
                  </p>
                  <VcInput
                    v-model="comment"
                    :label="t('SECURITY_POSTURE.GUARD.COMMENT')"
                    :placeholder="t('SECURITY_POSTURE.GUARD.LOWER_COMMENT_PLACEHOLDER')"
                  />
                  <div class="sp-actions">
                    <VcButton
                      :icon="lowersAtOnce ? 'lucide-lock-open' : 'lucide-send'"
                      :loading="busy === 'level'"
                      :disabled="!!busy"
                      @click="applyLevel(shown)"
                      >{{
                        lowersAtOnce ? t("SECURITY_POSTURE.GUARD.SWITCH_TO", { mode: modeName(shown) }) : t("SECURITY_POSTURE.GUARD.ASK_SWITCH_TO", { mode: modeName(shown) })
                      }}</VcButton
                    >
                  </div>
                </template>
              </template>

              <!-- Stronger: applies at once -->
              <template v-else>
                <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.APPLIES_AT_ONCE") }}</p>
                <div class="sp-actions">
                  <VcButton
                    icon="lucide-shield-check"
                    :loading="busy === 'level'"
                    :disabled="!!busy"
                    @click="applyLevel(shown)"
                    >{{ t("SECURITY_POSTURE.GUARD.SWITCH_TO", { mode: modeName(shown) }) }}</VcButton
                  >
                </div>
              </template>
            </div>
          </div>
        </section>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
// Protection mode: pick a mode, see what it does against now, then apply it, ask for it, or set each rule (Custom).
import { useBlade, usePermissions, useUser, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcButton, VcContainer, VcIcon, VcInput } from "@vc-shell/framework/ui";
import { computed, onMounted, ref, watch } from "vue";
import { api, guardLevelIndex, type GuardAction, type GuardRequest, type GuardRule, type GuardStatus } from "../api";
import { formatDateTime, relative } from "../format";
import {
  actionShort,
  actionStrength,
  CUSTOM_ACTIONS,
  CUSTOM_MODE,
  GUARD_MODES,
  levelKey,
  levelName,
  MODE_ICONS,
  modeName,
  modeText,
  requestSummary,
  ruleAction,
  ruleKey,
  sameUser,
} from "../guard-format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-guard-mode", name: "SecurityPostureGuardMode", permissions: ["security-posture:read"] });

const DEFAULT_LOCKDOWN_HOURS = 24;
const MAX_LOCKDOWN_HOURS = 72;

/** mode: the mode to show first (0..3, 4 = Custom) */
const { options, openBlade, callParent } = useBlade<{ mode?: number }>();
const { hasAccess } = usePermissions();
const { user } = useUser();

const status = ref<GuardStatus>();
const loading = ref(false);
const loadError = ref<string>();
const busy = ref<"level" | "custom" | "off">();

const canManage = computed(() => hasAccess("security-posture:manage"));
const level = computed(() => guardLevelIndex(status.value?.level));
const inLockdown = computed(() => level.value === 3);
const customOn = computed(() => !!status.value?.customMode && !inLockdown.value);
/** what is in force: a level 0..3, or Custom (4) */
const currentMode = computed(() => (customOn.value ? CUSTOM_MODE : level.value));
const pendingLevel = computed(() => status.value?.pendingLevelRequest ?? undefined);
const pendingCustom = computed(() => status.value?.pendingCustomRequest ?? undefined);
const noBreakGlass = computed(() => !!status.value && !status.value.breakGlassUsers.length);
const isBreakGlass = computed(() => !!status.value?.breakGlassUsers.some((u) => sameUser(u, user.value?.userName)));

const subtitle = computed(() => {
  if (!status.value) return "";
  if (customOn.value) return t("SECURITY_POSTURE.GUARD.SUBTITLE_CUSTOM");
  return t("SECURITY_POSTURE.GUARD.SUBTITLE", { level: level.value, name: levelName(level.value) });
});

async function load() {
  loading.value = true;
  loadError.value = undefined;
  try {
    status.value = await api.guardStatus();
  } catch (error) {
    loadError.value = (error as Error).message;
  } finally {
    loading.value = false;
  }
}

/** the Guard screen behind this blade shows the mode and what waits; it reloads after every change here */
const reloadParent = () => callParent("reload").catch(() => undefined);

// ---- Rules in each mode ----------------------------------------------------------------------------------------

const rules = computed<GuardRule[]>(() => status.value?.rules ?? []);
const customMap = computed(() => new Map((status.value?.customActions ?? []).map((x) => [ruleKey(x.ruleId), x.action])));
const weekByRule = computed(() => {
  const map = new Map<string, number>();
  for (const x of status.value?.lastWeekByRule ?? []) map.set(ruleKey(x.ruleId), (map.get(ruleKey(x.ruleId)) ?? 0) + x.count);
  return map;
});
const guardedAction = (r: GuardRule) => ruleAction(r, 1);
/** what the rule does now: its custom action in custom mode (Guarded's when not listed), else the level's */
function nowAction(r: GuardRule): GuardAction {
  return customOn.value ? (customMap.value.get(ruleKey(r.id)) ?? guardedAction(r)) : ruleAction(r, level.value);
}
const savedCustomAction = (r: GuardRule) => customMap.value.get(ruleKey(r.id)) ?? guardedAction(r);

/** the custom editor's choices by upper-case rule id; follows the server until the person edits */
const draft = ref<Record<string, GuardAction>>({});
const draftEdited = ref(false);
function initDraft() {
  draft.value = Object.fromEntries(rules.value.map((r) => [ruleKey(r.id), savedCustomAction(r)]));
  draftEdited.value = false;
}
watch(status, () => {
  if (!draftEdited.value) initDraft();
});
const draftAction = (r: GuardRule) => draft.value[ruleKey(r.id)] ?? savedCustomAction(r);
const actionAt = (r: GuardRule, mode: number) => (mode === CUSTOM_MODE ? draftAction(r) : ruleAction(r, mode));

function setDraft(id: string, action: GuardAction) {
  draft.value = { ...draft.value, [id]: action };
  draftEdited.value = true;
  outcome.value = undefined;
}
function resetDraft() {
  draft.value = Object.fromEntries(rules.value.map((r) => [ruleKey(r.id), guardedAction(r)]));
  draftEdited.value = true;
  outcome.value = undefined;
}

const editorRows = computed(() =>
  rules.value.map((r) => {
    const action = draftAction(r);
    const now = nowAction(r);
    return {
      id: ruleKey(r.id),
      rule: r,
      guarded: guardedAction(r),
      action,
      changed: action !== now,
      weaker: actionStrength(action) < actionStrength(now),
      week: weekByRule.value.get(ruleKey(r.id)) ?? 0,
    };
  }),
);
const customDirty = computed(() => editorRows.value.some((r) => r.changed));
const draftIsGuarded = computed(() => editorRows.value.every((r) => r.action === r.guarded));
const customWeakerRules = computed(() => editorRows.value.filter((r) => r.weaker).length);
/** saving goes to a second person: a rule gets weaker, or custom mode would leave Strict or Lockdown */
const customWeaker = computed(() => !customAtOnce.value && (customWeakerRules.value > 0 || (!customOn.value && level.value >= 2)));
const customAtOnce = computed(() => inLockdown.value && isBreakGlass.value);
const customWeakerText = computed(() =>
  customWeakerRules.value
    ? t("SECURITY_POSTURE.GUARD.CUSTOM_WEAKER_NOTE", { count: customWeakerRules.value })
    : t("SECURITY_POSTURE.GUARD.CUSTOM_LEAVE_LEVEL_NOTE", { level: levelName(level.value) }),
);
/** rules whose custom action differs from Guarded, for the Custom card */
const customChangedCount = computed(() => rules.value.filter((r) => savedCustomAction(r) !== guardedAction(r)).length);

// ---- Mode picker and preview -----------------------------------------------------------------------------------

/** the card a person picked to look at; nothing is applied until the button under the preview */
const selected = ref<number>();
const shown = computed(() => selected.value ?? currentMode.value);
const outcome = ref<{ tone: "success" | "info" | "danger"; text: string; approvals?: boolean }>();
const comment = ref<string | number | Date | null | undefined>("");
const hours = ref<string | number | Date | null | undefined>(DEFAULT_LOCKDOWN_HOURS);

function select(mode: number) {
  if (selected.value !== mode) {
    outcome.value = undefined;
    comment.value = "";
  }
  selected.value = mode;
  if (mode === 3) hours.value = Math.min(status.value?.lockdownHours ?? DEFAULT_LOCKDOWN_HOURS, MAX_LOCKDOWN_HOURS);
}

const COUNT_KEYS: Record<GuardAction, string> = {
  RequireApproval: "SECURITY_POSTURE.GUARD.PREVIEW_APPROVAL",
  Notify: "SECURITY_POSTURE.GUARD.PREVIEW_RECORD",
  Block: "SECURITY_POSTURE.GUARD.PREVIEW_BLOCK",
  Allow: "SECURITY_POSTURE.GUARD.PREVIEW_ALLOW",
};
const previewCounts = computed(() => {
  const counts: Record<GuardAction, number> = { RequireApproval: 0, Notify: 0, Block: 0, Allow: 0 };
  for (const r of rules.value) counts[actionAt(r, shown.value)]++;
  return (["RequireApproval", "Notify", "Block", "Allow"] as GuardAction[])
    .filter((a) => a !== "Allow" || counts.Allow)
    .map((action) => ({ action, count: counts[action], label: t(COUNT_KEYS[action]) }));
});

const previewChanges = computed(() =>
  rules.value
    .map((r) => ({ id: ruleKey(r.id), title: r.title, from: nowAction(r), to: actionAt(r, shown.value) }))
    .filter((c) => c.from !== c.to)
    .map((c) => ({ ...c, stronger: actionStrength(c.to) > actionStrength(c.from) }))
    .sort((a, b) => Number(a.stronger) - Number(b.stronger)),
);
const previewMatched = computed(() => previewChanges.value.reduce((sum, c) => sum + (weekByRule.value.get(c.id) ?? 0), 0));

/** a level that lets more through than now goes to a second person; Lockdown always applies at once */
function weaker(mode: number): boolean {
  if (mode === currentMode.value || mode === 3) return false;
  if (inLockdown.value) return true;
  if (customOn.value) return rules.value.some((r) => actionStrength(ruleAction(r, mode)) < actionStrength(nowAction(r)));
  return mode < level.value;
}
// a break-glass account may leave lockdown alone; everything else weaker waits for another person
const lowersAtOnce = computed(() => inLockdown.value && isBreakGlass.value);

const shownPending = computed(() => (shown.value === CUSTOM_MODE ? pendingCustom.value : pendingLevel.value));
const pendingSummary = (r: GuardRequest) => requestSummary(r, guardLevelIndex);

function requestedTag(mode: number): string | undefined {
  if (mode === CUSTOM_MODE) return pendingCustom.value?.number;
  const p = pendingLevel.value;
  return p && guardLevelIndex(p.level) === mode ? p.number : undefined;
}

const hoursValue = computed(() => Number(hours.value));
const validHours = computed(() => Number.isInteger(hoursValue.value) && hoursValue.value >= 1 && hoursValue.value <= MAX_LOCKDOWN_HOURS);
const lockdownEndPreview = computed(() => (validHours.value ? formatDateTime(new Date(Date.now() + hoursValue.value * 3_600_000).toISOString()) : "—"));

function sent(number: string) {
  outcome.value = { tone: "info", text: t("SECURITY_POSTURE.GUARD.SENT_FOR_APPROVAL", { number }), approvals: true };
}

async function applyLevel(mode: number) {
  busy.value = "level";
  outcome.value = undefined;
  const before = pendingLevel.value?.id;
  try {
    const text = String(comment.value ?? "").trim();
    const result = await api.setGuardLevel({ level: levelKey(mode), comment: text || undefined, hours: mode === 3 ? hoursValue.value : undefined });
    status.value = result;
    selected.value = undefined;
    comment.value = "";
    const now = guardLevelIndex(result.level);
    const request = result.pendingLevelRequest;
    if (now === mode && (!result.customMode || mode === 3)) {
      outcome.value = { tone: "success", text: t("SECURITY_POSTURE.GUARD.LEVEL_CHANGED", { level: levelName(mode) }) };
    } else if (request && (request.id !== before || guardLevelIndex(request.level) === mode)) {
      sent(request.number);
    }
    void reloadParent();
  } catch (error) {
    outcome.value = { tone: "danger", text: (error as Error).message };
  } finally {
    busy.value = undefined;
  }
}

async function saveCustom() {
  busy.value = "custom";
  outcome.value = undefined;
  const before = pendingCustom.value?.id;
  try {
    const actions = rules.value
      .map((r) => ({ ruleId: r.id, action: draftAction(r) }))
      .filter((x, i) => x.action !== "Allow" && x.action !== guardedAction(rules.value[i]));
    const text = String(comment.value ?? "").trim();
    const result = await api.setCustom({ enabled: true, actions, comment: text || undefined });
    status.value = result;
    comment.value = "";
    const request = result.pendingCustomRequest;
    if (request && request.id !== before) {
      // the draft stays as asked for, so the person still sees what waits for approval
      sent(request.number);
    } else {
      draftEdited.value = false;
      initDraft();
      selected.value = undefined;
      outcome.value = { tone: "success", text: t("SECURITY_POSTURE.GUARD.CUSTOM_SAVED") };
    }
    void reloadParent();
  } catch (error) {
    outcome.value = { tone: "danger", text: (error as Error).message };
  } finally {
    busy.value = undefined;
  }
}

async function turnCustomOff() {
  busy.value = "off";
  outcome.value = undefined;
  const before = pendingLevel.value?.id;
  try {
    const result = await api.setGuardLevel({ level: "Guarded" });
    status.value = result;
    if (!result.customMode) {
      draftEdited.value = false;
      initDraft();
      selected.value = undefined;
      outcome.value = { tone: "success", text: t("SECURITY_POSTURE.GUARD.CUSTOM_OFF") };
    } else if (result.pendingLevelRequest && result.pendingLevelRequest.id !== before) {
      sent(result.pendingLevelRequest.number);
    }
    void reloadParent();
  } catch (error) {
    outcome.value = { tone: "danger", text: (error as Error).message };
  } finally {
    busy.value = undefined;
  }
}

function openApprovals() {
  openBlade({ name: "SecurityPostureApprovals", isWorkspace: true });
}

/** the rules table; `compare` opens it comparing two modes (0..3, 4 = Custom) */
const openRules = (compare?: number[]) =>
  openBlade({ name: "SecurityPostureGuardRules", options: { level: level.value, compare: compare?.length === 2 ? compare : undefined } });

const toolbar = computed<IBladeToolbar[]>(() => []);

onMounted(async () => {
  await load();
  // opened from a step on the Guard screen ("End the lockdown", "Turn on Guarded"): that mode is shown first
  if (options.value?.mode !== undefined) select(options.value.mode);
});

useRefreshOnReturn(load);
</script>
