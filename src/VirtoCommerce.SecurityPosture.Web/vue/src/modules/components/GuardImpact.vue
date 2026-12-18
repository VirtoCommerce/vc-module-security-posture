<template>
  <!-- outside Protect: the people Protect would block, and a picker to make some of them temporary operators first -->
  <div
    v-if="people.length || count > 0"
    class="sp-gimpact"
  >
    <div class="sp-gimpact__head">
      <div class="sp-gimpact__text">
        <!-- the names repeat in the picker, so the open picker leaves them out here -->
        <p
          v-if="people.length && !picking"
          class="sp-gimpact__title"
        >
          {{ title }}
        </p>
        <p class="sp-gimpact__detail">{{ detail }}</p>
      </div>
      <VcButton
        v-if="canGive && pickable.length && !picking"
        variant="outline"
        size="sm"
        icon="lucide-user-plus"
        @click="openPicker"
        >{{ t("SECURITY_POSTURE.GUARD.MAKE_OPERATORS") }}</VcButton
      >
    </div>

    <fieldset
      v-if="picking"
      class="sp-gimpact__pick"
    >
      <legend class="sp-gimpact__legend">{{ t("SECURITY_POSTURE.GUARD.PICK_TITLE") }}</legend>
      <p class="sp-gimpact__help">{{ t("SECURITY_POSTURE.GUARD.PICK_NOTE") }}</p>

      <!-- a small table: who, and how many risky changes they made last week -->
      <div class="sp-gimpact__table">
        <label class="sp-gimpact__row sp-gimpact__row--head">
          <input
            type="checkbox"
            :checked="allPicked"
            :indeterminate.prop="picked.length > 0 && !allPicked"
            :disabled="busy"
            @change="toggleAll"
          />
          <span class="sp-gimpact__name">{{ t("SECURITY_POSTURE.GUARD.PICK_ALL") }}</span>
          <span class="sp-gimpact__count">{{ t("SECURITY_POSTURE.GUARD.PICK_COUNT_HEADER") }}</span>
        </label>
        <label
          v-for="p in pickable"
          :key="p.actor"
          class="sp-gimpact__row"
          :class="{ 'is-picked': picked.includes(p.actor) }"
        >
          <input
            type="checkbox"
            :checked="picked.includes(p.actor)"
            :disabled="busy"
            @change="toggle(p.actor)"
          />
          <span class="sp-gimpact__name">{{ p.actor }}</span>
          <span class="sp-gimpact__count">{{ p.count }}</span>
        </label>
      </div>

      <!-- how long: the same three choices as the temporary operator form; a day by default, enough to switch and check -->
      <div class="sp-gimpact__field">
        <span
          :id="`sp-gimpact-hours-label-${uid}`"
          class="sp-gimpact__label"
          >{{ t("SECURITY_POSTURE.GUARD.ACCESS_HOURS") }}</span
        >
        <div
          class="sp-gimpact__hours"
          role="radiogroup"
          :aria-labelledby="`sp-gimpact-hours-label-${uid}`"
        >
          <label
            v-for="h in GUARD_ACCESS_HOURS"
            :key="h"
            class="sp-gimpact__hour"
            :class="{ 'sp-gimpact__hour--on': hours === h }"
          >
            <input
              type="radio"
              :name="`sp-gimpact-hours-${uid}`"
              :value="h"
              :checked="hours === h"
              :disabled="busy"
              @change="hours = h"
            />
            <span>{{ durationLabel(h) }}</span>
          </label>
        </div>
      </div>

      <VcInput
        v-model="reason"
        :label="t('SECURITY_POSTURE.GUARD.ACCESS_REASON_LABEL')"
        :placeholder="t('SECURITY_POSTURE.GUARD.ACCESS_REASON_PLACEHOLDER')"
        :disabled="busy"
        required
      />

      <div class="sp-gimpact__actions">
        <VcButton
          size="sm"
          :loading="busy"
          :disabled="busy || !picked.length || !reasonText"
          @click="apply"
          >{{ picked.length ? t("SECURITY_POSTURE.GUARD.PICK_APPLY_COUNT", { count: picked.length }) : t("SECURITY_POSTURE.GUARD.PICK_APPLY") }}</VcButton
        >
        <VcButton
          variant="outline"
          size="sm"
          :disabled="busy"
          @click="picking = false"
          >{{ t("SECURITY_POSTURE.GUARD.CANCEL") }}</VcButton
        >
      </div>
    </fieldset>

    <p
      v-if="!picking"
      class="sp-gimpact__hint"
    >
      {{ t("SECURITY_POSTURE.GUARD.PERMANENT_HINT") }}
    </p>

    <p
      v-if="outcome"
      class="sp-gimpact__result"
      :class="`sp-gimpact__result--${outcome.tone}`"
      role="status"
    >
      {{ outcome.text }}
    </p>
  </div>
</template>

<script setup lang="ts">
// What Protect would have stopped last week and who made those changes. A security officer can make the people
// temporary operators here (for 1 hour, 4 hours or a day, with a reason) before turning Protect on. Permanent operators
// live in the server configuration, so this block only points there.
import { useUser } from "@vc-shell/framework";
import { VcButton, VcInput } from "@vc-shell/framework/ui";
import { computed, getCurrentInstance, ref } from "vue";
import { api, GUARD_ACCESS_HOURS, type GuardStatus } from "../api";
import { formatDateTime } from "../format";
import { durationLabel, sameUser } from "../guard-format";
import { t } from "../i18n";

const props = defineProps<{ status: GuardStatus; canGive: boolean }>();
const emit = defineEmits<{ (e: "update", status: GuardStatus): void }>();

const NAMES = 5;
/** the radio group name must differ when the block shows twice (the steps list and the mode dialog) */
const uid = getCurrentInstance()?.uid ?? 0;

const { user } = useUser();

const count = computed(() => props.status.wouldStopLastWeek ?? 0);
/** who made the changes Protect would have refused, minus the permanent operators, most changes first */
const people = computed(() =>
  (props.status.wouldStopBy ?? []).filter((x) => !!x.actor && !props.status.operators.some((o) => sameUser(o, x.actor))),
);
/** only Backoffice users can be operators; customers, unknown names, people who already are temporary operators and
 * yourself (that would wait for another person's approval) are left out of the picker */
const pickable = computed(() =>
  people.value.filter(
    (x) =>
      x.canBeOperator &&
      !sameUser(x.actor, user.value?.userName) &&
      !props.status.activeAccess.some((a) => a.users.some((u) => sameUser(u, x.actor))),
  ),
);
const title = computed(() => {
  const names = people.value
    .slice(0, NAMES)
    .map((x) => x.actor)
    .join(", ");
  const rest = people.value.length - NAMES;
  return t("SECURITY_POSTURE.GUARD.WOULD_STOP_TITLE", {
    people: rest > 0 ? `${names} ${t("SECURITY_POSTURE.GUARD.WOULD_STOP_MORE", { count: rest })}` : names,
  });
});

const picking = ref(false);
const picked = ref<string[]>([]);
const hours = ref<number>(24);
const reason = ref<string | number | Date | null | undefined>("");
const reasonText = computed(() => String(reason.value ?? "").trim());
// "Their changes" needs the names above it; with the picker open (no names) the count stands alone
const detail = computed(() =>
  people.value.length && !picking.value
    ? t("SECURITY_POSTURE.GUARD.WOULD_STOP", { count: count.value })
    : t("SECURITY_POSTURE.GUARD.WOULD_STOP_COUNT", { count: count.value }),
);
const busy = ref(false);
const outcome = ref<{ tone: "success" | "info" | "danger"; text: string }>();
const allPicked = computed(() => pickable.value.length > 0 && picked.value.length === pickable.value.length);

function openPicker() {
  picked.value = [];
  hours.value = 24;
  reason.value = "";
  outcome.value = undefined;
  picking.value = true;
}

function toggle(actor: string) {
  picked.value = picked.value.includes(actor) ? picked.value.filter((x) => x !== actor) : [...picked.value, actor];
}

function toggleAll() {
  picked.value = allPicked.value ? [] : pickable.value.map((x) => x.actor);
}

/** a security officer makes other people temporary operators at once */
async function apply() {
  const names = [...picked.value];
  if (!names.length || !reasonText.value || busy.value) return;
  busy.value = true;
  outcome.value = undefined;
  try {
    const result = await api.giveGuardAccess({ users: names, hours: hours.value, reason: reasonText.value });
    picking.value = false;
    outcome.value =
      result.state === "Pending"
        ? { tone: "info", text: t("SECURITY_POSTURE.GUARD.SENT_FOR_APPROVAL", { number: result.number }) }
        : { tone: "success", text: t("SECURITY_POSTURE.GUARD.MADE_OPERATORS", { names: names.join(", "), date: formatDateTime(result.expiresDate) }) };
    // the status now lists them among the temporary operators and drops them from the picker
    emit("update", await api.guardStatus());
  } catch (error) {
    outcome.value = { tone: "danger", text: t("SECURITY_POSTURE.GUARD.LIST_FAILED", { error: (error as Error).message }) };
  } finally {
    busy.value = false;
  }
}
</script>

<style lang="scss">
// what Protect would block, with the way to make those people temporary operators.
// A plain card inside the warning step: the step's color says "attention", the card holds the details.
.sp-gimpact {
  --gi-border: var(--neutrals-200, #e5e7eb);
  --gi-subtle: var(--neutrals-50, #fafafa);
  --gi-text: var(--neutrals-900, #111827);
  --gi-text-2: var(--neutrals-600, #4b5563);
  --gi-text-3: var(--neutrals-500, #6b7280);
  --gi-primary: var(--primary-500, #319ed4);

  flex: 1 1 100%;
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 12px;
  border: 1px solid var(--gi-border);
  border-radius: 8px;
  background: var(--additional-50, #fff);
  font-size: 13px;
  line-height: 1.45;
  color: var(--gi-text-2);

  p {
    margin: 0;
  }

  &__head {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    gap: 8px 12px;
  }

  &__text {
    flex: 1 1 260px;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
    overflow-wrap: anywhere;
  }

  &__title {
    font-weight: 600;
    color: var(--gi-text);
  }

  // the picker: a form under the summary, separated by a rule
  &__pick {
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-width: 0;
    margin: 0;
    padding: 12px 0 0;
    border: 0;
    border-top: 1px solid var(--gi-border);
  }

  &__legend {
    float: left; // keeps the legend inside the fieldset's flow, so the gap applies
    width: 100%;
    padding: 0;
    font-size: 14px;
    font-weight: 600;
    color: var(--gi-text);

    + * {
      clear: both;
    }
  }

  &__help {
    margin-top: -8px !important;
    color: var(--gi-text-3);
  }

  // who to make a temporary operator: rows with the count in its own right-aligned column
  &__table {
    border: 1px solid var(--gi-border);
    border-radius: 6px;
    overflow: hidden;
  }

  &__row {
    display: flex;
    align-items: center;
    gap: 10px;
    min-height: 36px;
    padding: 0 12px;
    border-top: 1px solid var(--gi-border);
    color: var(--gi-text);
    cursor: pointer;

    &:first-child {
      border-top: 0;
    }

    input {
      flex: none;
      width: 16px;
      height: 16px;
      margin: 0;
      accent-color: var(--gi-primary);
    }

    &:hover {
      background: var(--gi-subtle);
    }

    &.is-picked {
      background: var(--primary-50, #eef7fc);
    }

    &--head {
      min-height: 32px;
      background: var(--gi-subtle);
      font-size: 12px;
      font-weight: 600;
      color: var(--gi-text-2);
    }
  }

  &__name {
    flex: 1 1 auto;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  &__count {
    flex: none;
    text-align: end;
    font-variant-numeric: tabular-nums;
    color: var(--gi-text-2);
  }

  // a label above its control, like the Why field below it
  &__field {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  &__label {
    font-size: 13px;
    font-weight: 600;
    color: var(--gi-text);
  }

  &__hours {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }

  &__hour {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 32px;
    padding: 0 12px;
    border: 1px solid var(--gi-border);
    border-radius: 6px;
    background: var(--additional-50, #fff);
    color: var(--gi-text);
    cursor: pointer;

    input {
      margin: 0;
      accent-color: var(--gi-primary);
    }

    &--on {
      border-color: var(--gi-primary);
      background: var(--primary-50, #eef7fc);
    }

    &:focus-within {
      outline: 2px solid var(--gi-primary);
      outline-offset: 2px;
    }
  }

  &__actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }

  &__hint {
    font-size: 12px;
    color: var(--gi-text-3);
  }

  &__result {
    &--success {
      color: var(--success-700, #2b6141);
    }

    &--info {
      color: var(--warning-700, #8a5a07);
      font-weight: 600;
    }

    &--danger {
      color: var(--danger-600, #ed2020);
    }
  }
}
</style>
