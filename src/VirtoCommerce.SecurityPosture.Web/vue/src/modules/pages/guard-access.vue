<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.GUARD.LET_THROUGH')"
    :toolbar-items="toolbar"
    :loading="loading"
    width="40%"
  >
    <VcContainer>
      <div class="sp-page sp-guard">
        <VcBanner
          v-if="noBreakGlass"
          variant="warning"
          icon="lucide-triangle-alert"
        >
          {{ t("SECURITY_POSTURE.GUARD.NO_BREAK_GLASS_INLINE") }}
        </VcBanner>

        <!-- Who is let through -->
        <section
          v-if="status"
          class="sp-panel"
        >
          <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.LET_THROUGH_NOTE") }}</p>
          <div class="sp-gl">
            <div
              v-for="l in lists"
              :key="l.id"
              class="sp-gl__list"
            >
              <h5>{{ l.title }}</h5>
              <div class="sp-guard-names">
                <span
                  v-for="name in l.values"
                  :key="name"
                  class="sp-guard-name"
                >
                  {{ name }}
                  <button
                    v-if="canManage"
                    type="button"
                    class="sp-guard-name__remove"
                    :disabled="!!busy"
                    :aria-label="t('SECURITY_POSTURE.GUARD.REMOVE_ITEM', { name })"
                    :title="t('SECURITY_POSTURE.GUARD.REMOVE_ITEM', { name })"
                    @click="removeFrom(l.id, name)"
                  >
                    ×
                  </button>
                </span>
                <span
                  v-if="!l.values.length"
                  :class="l.id === 'breakGlass' ? 'sp-guard-missing' : 'sp-note'"
                  >{{ l.id === "breakGlass" ? t("SECURITY_POSTURE.GUARD.NONE_SET") : t("SECURITY_POSTURE.GUARD.NONE") }}</span
                >
              </div>
              <div
                v-if="canManage"
                class="sp-gl__add"
              >
                <VcInput
                  v-model="adding[l.id]"
                  :placeholder="l.placeholder"
                  :aria-label="l.addLabel"
                  :disabled="!!busy"
                  @keydown.enter.prevent="addTo(l.id)"
                />
                <VcButton
                  variant="outline"
                  icon="lucide-plus"
                  :loading="busy === l.id"
                  :disabled="!!busy || !String(adding[l.id] ?? '').trim()"
                  @click="addTo(l.id)"
                  >{{ t("SECURITY_POSTURE.GUARD.ADD") }}</VcButton
                >
              </div>
              <p
                v-if="listOutcome[l.id]"
                class="sp-gl__result"
                :class="`sp-gl__result--${listOutcome[l.id]!.tone}`"
                role="status"
              >
                {{ listOutcome[l.id]!.text }}
                <button
                  v-if="listOutcome[l.id]!.approvals"
                  type="button"
                  class="sp-link"
                  @click="openApprovals"
                >
                  {{ t("SECURITY_POSTURE.GUARD.OPEN_APPROVALS") }}
                </button>
              </p>
            </div>
          </div>
          <dl class="sp-kv">
            <dt>{{ t("SECURITY_POSTURE.GUARD.PERMITS") }}</dt>
            <dd>{{ t("SECURITY_POSTURE.GUARD.PERMIT_MINUTES", { minutes: status.permitMinutes }) }}</dd>
          </dl>

          <div
            v-if="canManage && level >= 2"
            class="sp-guard-signout"
          >
            <div>
              <b>{{ t("SECURITY_POSTURE.GUARD.SIGN_OUT_TITLE") }}</b>
              <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.SIGN_OUT_TEXT") }}</p>
            </div>
            <VcButton
              variant="outline"
              icon="lucide-log-out"
              :loading="busy === 'signout'"
              @click="signOutEveryone"
              >{{ t("SECURITY_POSTURE.GUARD.SIGN_OUT_BUTTON") }}</VcButton
            >
          </div>
        </section>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
// Who is let through: break-glass accounts and trusted clients. Security Guard itself may send a change here for approval.
import { notification, useBlade, usePermissions, usePopup, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcButton, VcContainer, VcInput } from "@vc-shell/framework/ui";
import { computed, onMounted, reactive, ref } from "vue";
import { api, guardLevelIndex, revokedCount, type GuardStatus } from "../api";
import { sameUser } from "../guard-format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-guard-access", name: "SecurityPostureGuardAccess", permissions: ["security-posture:read"] });

const { openBlade, callParent } = useBlade();
const { hasAccess } = usePermissions();
const { showConfirmation } = usePopup();

const status = ref<GuardStatus>();
const loading = ref(false);
const busy = ref<"signout" | ListId>();

const canManage = computed(() => hasAccess("security-posture:manage"));
const level = computed(() => guardLevelIndex(status.value?.level));
const noBreakGlass = computed(() => !!status.value && !status.value.breakGlassUsers.length);

async function load() {
  loading.value = true;
  try {
    status.value = await api.guardStatus();
  } catch (error) {
    notification.error(t("SECURITY_POSTURE.GUARD.LOAD_FAILED", { error: (error as Error).message }));
  } finally {
    loading.value = false;
  }
}

async function signOutEveryone() {
  const users = status.value?.breakGlassUsers.join(", ") || t("SECURITY_POSTURE.GUARD.NONE");
  if (!(await showConfirmation(t("SECURITY_POSTURE.GUARD.SIGN_OUT_CONFIRM", { users })))) return;
  busy.value = "signout";
  try {
    const count = revokedCount(await api.revokeGuardSessions());
    notification.success(count === undefined ? t("SECURITY_POSTURE.GUARD.SIGNED_OUT") : t("SECURITY_POSTURE.GUARD.SIGNED_OUT_COUNT", { count }));
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = undefined;
  }
}

function openApprovals() {
  openBlade({ name: "SecurityPostureApprovals", isWorkspace: true });
}

// ---- Who is let through: platform settings, which Security Guard itself may send for approval ------------------

type ListId = "breakGlass" | "trusted";
const SETTINGS: Record<ListId, string> = {
  breakGlass: "SecurityPosture.Guard.BreakGlassUsers",
  trusted: "SecurityPosture.Guard.TrustedClients",
};
const adding = reactive<Record<ListId, string | number | Date | null | undefined>>({ breakGlass: "", trusted: "" });
const listOutcome = reactive<Partial<Record<ListId, { tone: "success" | "info" | "danger"; text: string; approvals?: boolean }>>>({});

const listValues = (id: ListId) => (id === "breakGlass" ? status.value?.breakGlassUsers : status.value?.trustedClients) ?? [];
const lists = computed(() => [
  {
    id: "breakGlass" as const,
    title: t("SECURITY_POSTURE.GUARD.BREAK_GLASS"),
    values: listValues("breakGlass"),
    placeholder: t("SECURITY_POSTURE.GUARD.ADD_BREAK_GLASS_PLACEHOLDER"),
    addLabel: t("SECURITY_POSTURE.GUARD.ADD_BREAK_GLASS"),
  },
  {
    id: "trusted" as const,
    title: t("SECURITY_POSTURE.GUARD.TRUSTED_CLIENTS"),
    values: listValues("trusted"),
    placeholder: t("SECURITY_POSTURE.GUARD.ADD_TRUSTED_PLACEHOLDER"),
    addLabel: t("SECURITY_POSTURE.GUARD.ADD_TRUSTED"),
  },
]);

async function saveList(id: ListId, values: string[]): Promise<boolean> {
  busy.value = id;
  listOutcome[id] = undefined;
  try {
    const result = await api.saveSettings([{ name: SETTINGS[id], value: values.join(",") }]);
    if (result.ok) {
      listOutcome[id] = { tone: "success", text: t("SECURITY_POSTURE.GUARD.LIST_SAVED") };
    } else if (result.requestNumber) {
      listOutcome[id] = { tone: "info", text: t("SECURITY_POSTURE.GUARD.SENT_FOR_APPROVAL", { number: result.requestNumber }), approvals: true };
    } else {
      listOutcome[id] = { tone: "danger", text: t("SECURITY_POSTURE.GUARD.LIST_FAILED", { error: result.message ?? "" }) };
      return false;
    }
    await load();
    void callParent("reload").catch(() => undefined);
    void reloadEvents();
    return true;
  } finally {
    busy.value = undefined;
  }
}

async function addTo(id: ListId) {
  const value = String(adding[id] ?? "").trim();
  if (!value || busy.value) return;
  const current = listValues(id);
  if (current.some((x) => sameUser(x, value))) {
    adding[id] = "";
    listOutcome[id] = { tone: "info", text: t("SECURITY_POSTURE.GUARD.LIST_ALREADY", { name: value }) };
    return;
  }
  if (await saveList(id, [...current, value])) adding[id] = "";
}

function removeFrom(id: ListId, name: string) {
  if (busy.value) return;
  void saveList(
    id,
    listValues(id).filter((x) => x !== name),
  );
}

const toolbar = computed<IBladeToolbar[]>(() => []);

onMounted(load);

useRefreshOnReturn(load);
</script>
