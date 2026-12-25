<template>
  <VcBlade
    :title="canGive ? t('SECURITY_POSTURE.GUARD.ADD_TEMP_OPERATOR') : t('SECURITY_POSTURE.GUARD.ASK_TEMP_OPERATOR')"
    :toolbar-items="toolbar"
    :loading="loading"
    width="40%"
  >
    <VcContainer>
      <div class="sp-page sp-guard">
        <!-- a permanent operator needs nothing here, unless they make other people temporary operators -->
        <VcBanner
          v-if="status && isPermanent && !canGive"
          variant="info"
          icon="lucide-info"
        >
          {{ t("SECURITY_POSTURE.GUARD.ACCESS_YOU_PERMANENT") }}
        </VcBanner>

        <section
          v-if="status && (canGive || !isPermanent)"
          class="sp-panel sp-ga"
        >
          <p class="sp-note">{{ canGive ? t("SECURITY_POSTURE.GUARD.ACCESS_FORM_NOTE") : t("SECURITY_POSTURE.GUARD.ACCESS_FORM_NOTE_SELF") }}</p>

          <!-- Who: the chosen people as chips; an officer adds Backoffice users, anyone else only themself -->
          <fieldset class="sp-ga__group">
            <legend>{{ t("SECURITY_POSTURE.GUARD.ACCESS_WHO") }}</legend>
            <div class="sp-ga__chips">
              <span
                v-for="name in users"
                :key="name"
                class="sp-ga__chip"
              >
                {{ name }}<template v-if="sameUser(name, me)"> ({{ t("SECURITY_POSTURE.GUARD.YOU") }})</template>
                <button
                  v-if="canGive && !emergency"
                  type="button"
                  class="sp-ga__chip-remove"
                  :disabled="busy"
                  :aria-label="t('SECURITY_POSTURE.GUARD.REMOVE_ITEM', { name })"
                  :title="t('SECURITY_POSTURE.GUARD.REMOVE_ITEM', { name })"
                  @click="removeUser(name)"
                >
                  ×
                </button>
              </span>
              <span
                v-if="!users.length"
                class="sp-note"
                >{{ t("SECURITY_POSTURE.GUARD.ACCESS_NOBODY_YET") }}</span
              >
            </div>

            <template v-if="canGive && !emergency">
              <div class="sp-ga__add">
                <!-- a Backoffice account from the list; typing a user name only when the list can't be read -->
                <VcSelect
                  v-if="userSearch !== false"
                  :key="pickerKey"
                  :model-value="undefined"
                  :options="findUsers"
                  option-value="userName"
                  option-label="label"
                  :placeholder="t('SECURITY_POSTURE.GUARD.ADD_OPERATOR_PICK')"
                  :aria-label="t('SECURITY_POSTURE.GUARD.ADD_OPERATOR_PICK')"
                  :disabled="busy"
                  searchable
                  @update:model-value="pickUser"
                />
                <template v-else>
                  <VcInput
                    v-model="typed"
                    :placeholder="t('SECURITY_POSTURE.GUARD.ADD_OPERATOR_PLACEHOLDER')"
                    :aria-label="t('SECURITY_POSTURE.GUARD.ADD_OPERATOR_PLACEHOLDER')"
                    :disabled="busy"
                    @keydown.enter.prevent="addTyped"
                  />
                  <VcButton
                    variant="outline"
                    icon="lucide-plus"
                    :disabled="busy || !String(typed ?? '').trim()"
                    @click="addTyped"
                    >{{ t("SECURITY_POSTURE.GUARD.ADD") }}</VcButton
                  >
                </template>
                <VcButton
                  v-if="!isPermanent && !hasMe"
                  variant="outline"
                  icon="lucide-user"
                  :disabled="busy"
                  @click="addUser(myName())"
                  >{{ t("SECURITY_POSTURE.GUARD.ACCESS_ME") }}</VcButton
                >
              </div>
              <span
                v-if="pickNote"
                class="sp-note"
                role="status"
                >{{ pickNote }}</span
              >
            </template>
          </fieldset>

          <!-- How long: three choices; emergency lasts an hour -->
          <fieldset class="sp-ga__group">
            <legend>{{ t("SECURITY_POSTURE.GUARD.ACCESS_HOURS") }}</legend>
            <div
              class="sp-ga__durations"
              role="radiogroup"
              :aria-label="t('SECURITY_POSTURE.GUARD.ACCESS_HOURS')"
            >
              <label
                v-for="h in GUARD_ACCESS_HOURS"
                :key="h"
                class="sp-ga__duration"
                :class="{ 'sp-ga__duration--on': hoursValue === h, 'sp-ga__duration--off': busy || (emergency && h !== 1) }"
              >
                <input
                  type="radio"
                  name="sp-ga-hours"
                  :value="h"
                  :checked="hoursValue === h"
                  :disabled="busy || (emergency && h !== 1)"
                  @change="pickHours(h)"
                />
                <span>{{ durationLabel(h) }}</span>
              </label>
            </div>
            <span
              v-if="emergency"
              class="sp-note"
              >{{ t("SECURITY_POSTURE.GUARD.ACCESS_HOURS_EMERGENCY") }}</span
            >
          </fieldset>

          <!-- Why -->
          <VcInput
            v-model="reason"
            :label="t('SECURITY_POSTURE.GUARD.ACCESS_REASON_LABEL')"
            :placeholder="t('SECURITY_POSTURE.GUARD.ACCESS_REASON_PLACEHOLDER')"
            :disabled="busy"
            required
          />

          <!-- Emergency: one tick, only for a security officer; it makes you alone a temporary operator for an hour, at once -->
          <label
            v-if="canGive && !isPermanent"
            class="sp-ga__check sp-ga__emergency"
          >
            <input
              v-model="emergency"
              type="checkbox"
              :disabled="busy"
              @change="onEmergency"
            />
            <span class="sp-ga__choice">
              <b>{{ t("SECURITY_POSTURE.GUARD.EMERGENCY_ACCESS") }}</b>
              <span class="sp-note">{{ t("SECURITY_POSTURE.GUARD.EMERGENCY_ACCESS_HINT") }}</span>
            </span>
          </label>

          <p
            v-if="waitsForApproval"
            class="sp-gp__second"
          >
            <VcIcon
              icon="lucide-users"
              size="s"
            />
            {{ t("SECURITY_POSTURE.GUARD.ACCESS_SELF_WAITS") }}
          </p>
          <p
            v-else-if="users.length"
            class="sp-note"
          >
            {{ t("SECURITY_POSTURE.GUARD.ACCESS_AT_ONCE", { date: endPreview }) }}
          </p>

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

          <div class="sp-actions">
            <VcButton
              :variant="emergency ? 'danger' : 'primary'"
              :icon="waitsForApproval ? 'lucide-send' : 'lucide-user-plus'"
              :loading="busy"
              :disabled="busy || !valid"
              @click="submit"
              >{{ submitLabel }}</VcButton
            >
          </div>
        </section>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
// Add a temporary operator: who (Backoffice users), how long (1 hour, 4 hours or a day) and why. Temporary operators
// can make every risky change in Protect until the time ends. A security officer (manage or approve) makes other
// people temporary operators at once; for yourself it waits for another person's approval, unless a security officer
// ticks emergency: for themself alone, for an hour, at once. Permanent operators come from the server configuration
// and can't be picked here.
import { notification, useBlade, usePermissions, useUser, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcButton, VcContainer, VcIcon, VcInput, VcSelect } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import { api, GUARD_ACCESS_HOURS, type GuardStatus } from "../api";
import { formatDateTime } from "../format";
import { durationLabel, sameUser } from "../guard-format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-guard-access", name: "SecurityPostureGuardAccess", permissions: ["security-posture:read"] });

/** users: the people to make temporary operators, such as the person a blocked event names */
const { openBlade, callParent, options } = useBlade<{ users?: string[] }>();
const { hasAccess } = usePermissions();
const { user } = useUser();

const status = ref<GuardStatus>();
const loading = ref(false);
const busy = ref(false);
/** the platform's user search answers: people are picked from the list; false: a user name is typed instead */
const userSearch = ref<boolean>();

/** a security officer makes other people temporary operators at once */
const canGive = computed(() => hasAccess("security-posture:manage") || hasAccess("security-posture:approve"));
const me = computed(() => user.value?.userName);
const isPermanent = computed(() => !!status.value?.operators.some((o) => sameUser(o, me.value)));

const users = ref<string[]>([...(options.value?.users ?? [])]);
const hasMe = computed(() => users.value.some((u) => sameUser(u, me.value)));
const hours = ref<number>(GUARD_ACCESS_HOURS[0]);
const reason = ref<string | number | Date | null | undefined>("");
const emergency = ref(false);
const typed = ref<string | number | Date | null | undefined>("");
/** a new key empties the picker after a pick */
const pickerKey = ref(0);
const pickNote = ref<string>();
const outcome = ref<{ tone: "success" | "info" | "danger"; text: string; approvals?: boolean }>();

async function load() {
  loading.value = true;
  try {
    const [s] = await Promise.all([api.guardStatus(), canGive.value && userSearch.value === undefined ? probeUserSearch() : Promise.resolve()]);
    status.value = s;
    // someone who can't make other people temporary operators asks for themself
    if (!users.value.length && !canGive.value && !isPermanent.value) users.value = [myName()];
  } catch (error) {
    notification.error(t("SECURITY_POSTURE.GUARD.LOAD_FAILED", { error: (error as Error).message }));
  } finally {
    loading.value = false;
  }
}

/** asked once per visit: without the permission to search users (platform:security:query) the answer won't change */
async function probeUserSearch() {
  userSearch.value = (await api.backofficeUsers(undefined, 1)) !== undefined;
}

const myName = () => me.value ?? "";

/** Backoffice accounts matching the keyword, without permanent operators and people already chosen: "alice (alice@example.com)" */
async function findUsers(keyword?: string, skip?: number, ids?: string[]) {
  if (ids?.length || (skip ?? 0) > 0) return { results: [], totalCount: 0 };
  const found = await api.backofficeUsers(keyword);
  if (found === undefined) {
    userSearch.value = false;
    return { results: [], totalCount: 0 };
  }
  const results = found
    .filter((u) => !status.value?.operators.some((o) => sameUser(o, u.userName)) && !users.value.some((x) => sameUser(x, u.userName)))
    .map((u) => ({ userName: u.userName, label: u.email && !sameUser(u.email, u.userName) ? `${u.userName} (${u.email})` : u.userName }));
  return { results, totalCount: results.length };
}

function pickUser(value: unknown) {
  const name = typeof value === "string" ? value : (value as { userName?: string } | undefined)?.userName;
  if (name) addUser(name);
  pickerKey.value++;
}

function addTyped() {
  const name = String(typed.value ?? "").trim();
  if (name && addUser(name)) typed.value = "";
}

/** a permanent operator can't be named: the server refuses, so the form says so first */
function addUser(name: string): boolean {
  pickNote.value = undefined;
  outcome.value = undefined;
  if (status.value?.operators.some((o) => sameUser(o, name))) {
    pickNote.value = t("SECURITY_POSTURE.GUARD.ACCESS_IS_PERMANENT", { name });
    return false;
  }
  if (!users.value.some((u) => sameUser(u, name))) users.value = [...users.value, name];
  return true;
}

function removeUser(name: string) {
  users.value = users.value.filter((x) => x !== name);
  outcome.value = undefined;
}

function pickHours(value: number) {
  hours.value = value;
  outcome.value = undefined;
}

function onEmergency() {
  outcome.value = undefined;
  if (emergency.value) {
    users.value = [myName()];
    hours.value = 1;
  }
}

const hoursValue = computed(() => (emergency.value ? 1 : hours.value));
const reasonText = computed(() => String(reason.value ?? "").trim());
const valid = computed(() => users.value.length > 0 && !!reasonText.value);
/** a grant that includes yourself waits for another person, unless it is emergency */
const waitsForApproval = computed(() => !emergency.value && hasMe.value);
const endPreview = computed(() => formatDateTime(new Date(Date.now() + hoursValue.value * 3_600_000).toISOString()));
const submitLabel = computed(() => {
  if (emergency.value) return t("SECURITY_POSTURE.GUARD.OPEN_EMERGENCY_ACCESS");
  return waitsForApproval.value ? t("SECURITY_POSTURE.GUARD.ASK_APPROVAL") : t("SECURITY_POSTURE.GUARD.MAKE_TEMP_OPERATORS");
});

async function submit() {
  if (!valid.value || busy.value) return;
  busy.value = true;
  outcome.value = undefined;
  try {
    const result = await api.giveGuardAccess({
      users: users.value,
      hours: hoursValue.value,
      reason: reasonText.value,
      emergency: emergency.value || undefined,
    });
    if (result.state === "Pending") {
      outcome.value = { tone: "info", text: t("SECURITY_POSTURE.GUARD.SENT_FOR_APPROVAL", { number: result.number }), approvals: true };
    } else {
      outcome.value = {
        tone: "success",
        text: t("SECURITY_POSTURE.GUARD.MADE_OPERATORS", { names: users.value.join(", "), date: formatDateTime(result.expiresDate) }),
      };
    }
    reason.value = "";
    emergency.value = false;
    if (canGive.value) users.value = [];
    void callParent("reload").catch(() => undefined);
  } catch (error) {
    outcome.value = { tone: "danger", text: (error as Error).message };
  } finally {
    busy.value = false;
  }
}

function openApprovals() {
  openBlade({ name: "SecurityPostureApprovals", isWorkspace: true });
}

const toolbar = computed<IBladeToolbar[]>(() => []);

onMounted(load);

useRefreshOnReturn(load);
</script>

<style lang="scss">
// the temporary operator form: who, how long and why; emergency is one tick
.sp-ga {
  &__group {
    display: flex;
    flex-direction: column;
    gap: 6px;
    margin: 0;
    padding: 0;
    border: 0;
    min-width: 0;

    legend {
      margin-bottom: 4px;
      padding: 0;
      font-size: 13px;
      font-weight: 700;
      color: var(--fg-strong, #171717);
    }
  }

  &__check {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    min-height: 28px;
    font-size: 13px;
    color: var(--fg-1, #404040);
    cursor: pointer;

    input {
      margin-top: 3px;
      flex: none;
    }
  }

  &__choice {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }

  &__durations {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }

  &__duration {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-height: 36px;
    padding: 6px 14px;
    border: 1px solid var(--border-default, #ebebeb);
    border-radius: 999px;
    background: var(--bg-surface, #fff);
    color: var(--fg-1, #404040);
    font-size: 13px;
    cursor: pointer;

    input {
      margin: 0;
    }

    &--on {
      border-color: var(--color-primary-500, #319ed4);
      box-shadow: 0 0 0 1px var(--color-primary-500, #319ed4);
      background: var(--color-primary-50, #eef7fc);
      font-weight: 600;
    }

    &--off {
      cursor: default;
      opacity: 0.55;
    }

    &:focus-within {
      outline: 2px solid var(--color-primary-500, #319ed4);
      outline-offset: 2px;
    }
  }

  // the chosen people: removable chips
  &__chips {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
  }

  &__chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 4px 2px 10px;
    border-radius: 999px;
    border: 1px solid var(--color-primary-200, #b6dcf0);
    background: var(--color-primary-50, #eef7fc);
    font-size: 13px;
    overflow-wrap: anywhere;
  }

  // the picker (or the typed name) and the Me shortcut in one row
  &__add {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: flex-start;

    > :first-child {
      flex: 1 1 220px;
      min-width: 0;
    }
  }

  &__emergency {
    padding: 8px 10px;
    border: 1px solid var(--color-danger-200, #f9c4c4);
    border-radius: 8px;
    background: var(--color-danger-50, #fff1f1);
  }
}

// [dir] outranks the Admin Shell's `[dir] button` reset
[dir] .sp-ga__chip .sp-ga__chip-remove {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 24px;
  min-height: 24px;
  padding: 0;
  border: 0;
  border-radius: 999px;
  background: transparent;
  color: var(--fg-2, #737373);
  font: inherit;
  font-size: 16px;
  line-height: 1;
  cursor: pointer;

  &:hover:not(:disabled) {
    background: var(--color-danger-50, #fff1f1);
    color: var(--color-danger-700, #b71414);
  }

  &:focus-visible {
    outline: 2px solid var(--color-primary-500, #319ed4);
  }

  &:disabled {
    cursor: default;
    opacity: 0.5;
  }
}
</style>
