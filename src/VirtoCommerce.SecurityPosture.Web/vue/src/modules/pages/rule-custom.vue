<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.RULES.TAB_CUSTOM')"
    :subtitle="t('SECURITY_POSTURE.RULES.CUSTOM_SUBTITLE')"
    width="50%"
  >
    <VcContainer>
      <div class="sp-page">
        <section class="sp-panel">
          <div class="sp-form">
            <VcInput
              v-model="custom.id"
              :label="t('SECURITY_POSTURE.RULES.RULE_ID')"
              placeholder="CUSTOM-001"
            />
            <VcInput
              v-model="custom.title"
              :label="t('SECURITY_POSTURE.RULES.RULE_TITLE')"
              :placeholder="t('SECURITY_POSTURE.RULES.RULE_TITLE_PLACEHOLDER')"
            />
            <div class="sp-two">
              <VcSelect
                v-model="custom.category"
                :label="t('SECURITY_POSTURE.RULES.CATEGORY')"
                :options="categories"
                option-value="value"
                option-label="label"
                :clearable="false"
              />
              <VcSelect
                v-model="custom.severity"
                :label="t('SECURITY_POSTURE.RULES.SEVERITY')"
                :options="severities"
                option-value="value"
                option-label="label"
                :clearable="false"
              />
            </div>
            <VcSelect
              v-model="custom.asset"
              :label="t('SECURITY_POSTURE.RULES.CHECKS')"
              :options="ASSETS"
              option-value="value"
              option-label="label"
              :clearable="false"
            />
            <VcTextarea
              v-model="custom.cel"
              :label="t('SECURITY_POSTURE.RULES.CEL_EXPRESSION')"
              placeholder="identity.administratorCount <= 3"
              class="sp-mono"
            />
            <div
              class="sp-examples"
              role="group"
              :aria-label="t('SECURITY_POSTURE.RULES.CEL_EXAMPLES')"
            >
              <span class="sp-examples__label">{{ t("SECURITY_POSTURE.RULES.CEL_EXAMPLES") }}</span>
              <button
                v-for="e in EXAMPLES"
                :key="e.cel"
                type="button"
                class="sp-chip sp-example"
                :title="e.cel"
                @click="useExample(e)"
              >
                {{ e.title }}
              </button>
            </div>
            <VcHint
              >{{ t("SECURITY_POSTURE.RULES.CEL_HINT_FACTS") }} <code>item</code>{{ t("SECURITY_POSTURE.RULES.CEL_HINT_EXAMPLE") }}
              <code>item.ageDays &lt;= 180</code>.</VcHint
            >
            <VcInput
              v-model="custom.guidance"
              :label="t('SECURITY_POSTURE.RULES.HOW_TO_FIX')"
            />
            <div class="sp-actions">
              <VcButton
                variant="secondary"
                icon="lucide-flask-conical"
                :disabled="!custom.cel"
                :loading="busy === 'test'"
                @click="testRule"
                >{{ t("SECURITY_POSTURE.RULES.TEST_RULE") }}</VcButton
              >
              <VcButton
                icon="lucide-save"
                :disabled="!custom.id || !custom.title || !custom.cel || !canManage"
                :loading="busy === 'stage'"
                @click="stageRule"
                >{{ t("SECURITY_POSTURE.RULES.STAGE_RULE") }}</VcButton
              >
            </div>
            <div
              v-if="testResult"
              class="sp-test"
            >
              <p
                v-if="!testResult.valid"
                class="sp-late"
              >
                {{ testResult.error }}
              </p>
              <ul v-else>
                <li
                  v-for="r in testResult.results"
                  :key="r.asset"
                >
                  {{ r.asset }}:
                  <VcStatus :variant="outcomeVariant(r.outcome)">{{ outcomeLabel(r.outcome) }}</VcStatus>
                </li>
              </ul>
            </div>
            <p class="sp-note">{{ t("SECURITY_POSTURE.RULES.STAGED_NOTE_BLADE") }}</p>
          </div>
        </section>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, usePermissions } from "@vc-shell/framework";
import { VcBlade, VcButton, VcContainer, VcHint, VcInput, VcSelect, VcStatus, VcTextarea } from "@vc-shell/framework/ui";
import { computed, ref } from "vue";
import { api } from "../api";
import { t } from "../i18n";
import { categoryOptions, severityOptions } from "../rule-options";

defineBlade({ url: "/security-rule-custom", name: "SecurityPostureRuleCustom", permissions: ["security-posture:read"] });

const { callParent } = useBlade();
const { hasAccess } = usePermissions();
const canManage = computed(() => hasAccess("security-posture:manage"));

const ASSETS = computed(() => [
  { value: "installation", label: t("SECURITY_POSTURE.RULES.ASSET_INSTALLATION") },
  { value: "store", label: t("SECURITY_POSTURE.RULES.ASSET_STORE") },
  { value: "apiKey", label: t("SECURITY_POSTURE.RULES.ASSET_API_KEY") },
  { value: "oauthApp", label: t("SECURITY_POSTURE.RULES.ASSET_OAUTH_APP") },
]);
const categories = computed(categoryOptions);
const severities = computed(severityOptions);

// Facts as the collector names them (see Data/Rules/vc-best-practices.yaml and rules/facts/*.json).
const EXAMPLES = computed(() => [
  { title: t("SECURITY_POSTURE.RULES.EXAMPLE_ADMINS"), cel: "identity.administratorCount <= 3", asset: "installation", category: "IdentityAccess" },
  { title: t("SECURITY_POSTURE.RULES.EXAMPLE_SWAGGER"), cel: "!configuration.swaggerEnabled", asset: "installation", category: "ApplicationHardening" },
  { title: t("SECURITY_POSTURE.RULES.EXAMPLE_PASSWORD"), cel: "identity.password.requiredLength >= 12", asset: "installation", category: "IdentityAccess" },
  { title: t("SECURITY_POSTURE.RULES.EXAMPLE_API_KEYS"), cel: "item.ageDays <= 180", asset: "apiKey", category: "ApiIntegrations" },
]);

/** Fills the check (and the title, if still empty) from an example; the result of a previous test no longer applies. */
function useExample(e: { title: string; cel: string; asset: string; category: string }) {
  custom.value = { ...custom.value, cel: e.cel, asset: e.asset, category: e.category, title: custom.value.title || e.title };
  testResult.value = undefined;
}

const busy = ref<string>();
const custom = ref({ id: "CUSTOM-001", title: "", category: "IdentityAccess", severity: "medium", asset: "installation", cel: "", guidance: "" });
const testResult = ref<{ valid: boolean; error?: string; results: { asset: string; outcome: string }[] }>();

function outcomeVariant(outcome: string) {
  if (outcome === "Pass" || outcome === "true") return "success";
  if (outcome === "Fail" || outcome === "false") return "danger";
  return "warning";
}
function outcomeLabel(outcome: string) {
  if (outcome === "true") return t("SECURITY_POSTURE.RULES.PASS");
  if (outcome === "false") return t("SECURITY_POSTURE.RULES.FAIL");
  return outcome;
}

async function testRule() {
  busy.value = "test";
  try {
    testResult.value = await api.testRule(custom.value.cel, custom.value.asset);
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = undefined;
  }
}

async function stageRule() {
  busy.value = "stage";
  try {
    const v = await api.saveCustomRule({
      id: custom.value.id,
      title: custom.value.title,
      category: custom.value.category,
      severity: custom.value.severity,
      appliesTo: { asset: custom.value.asset, environments: [] },
      check: { facts: [], cel: custom.value.cel },
      remediation: { kind: "guided", guidance: custom.value.guidance },
    });
    notification.success(t("SECURITY_POSTURE.RULES.STAGED_NOTICE", { version: v.version }));
    // the staged version shows up in the Rules blade's updates
    await callParent("reload").catch(() => undefined);
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = undefined;
  }
}
</script>

<style lang="scss">
@use "../styles/shared";

.sp-two {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;

  @container (max-width: 520px) {
    grid-template-columns: minmax(0, 1fr);
  }
}

.sp-examples {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-top: -4px;

  &__label {
    font-size: 12px;
    color: var(--fg-2, #737373);
  }
}

[dir] .sp-chip.sp-example {
  padding: 4px 10px;
  min-height: 32px;
  font-size: 12px;
}

.sp-mono textarea {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}

.sp-test ul {
  margin: 0;
  padding-inline-start: 18px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.sp-late {
  color: var(--color-danger-600, #ed2020);
}
</style>
