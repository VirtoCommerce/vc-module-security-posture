<template>
  <ul class="sp-findings">
    <li
      v-for="item in items"
      :key="item.id"
    >
      <button
        type="button"
        class="sp-findings__row"
        :class="{ 'sp-findings__row--active': item.id === activeId }"
        @click="$emit('open', item.id)"
      >
        <span
          class="sp-findings__stripe"
          :class="`sp-findings__stripe--${item.severity.toLowerCase()}`"
          aria-hidden="true"
        ></span>
        <span class="sp-findings__main">
          <span class="sp-findings__title">{{ item.title }}</span>
          <span class="sp-findings__meta">
            <span>{{ item.asset }}</span>
            <span v-if="item.owner">{{ item.owner }}</span>
            <span
              v-if="item.due"
              :class="{ 'sp-findings__late': item.pastDue }"
              >{{ item.pastDue ? "late" : "due" }} {{ item.due }}</span
            >
          </span>
        </span>
        <span class="sp-findings__tags">
          <VcStatus
            v-if="item.regressed"
            variant="danger"
            >Regressed</VcStatus
          >
          <VcStatus :variant="severityVariant(item.severity)">{{ item.severity }}</VcStatus>
          <span
            v-if="item.points"
            class="sp-findings__points"
            :title="`Fixing it adds ${item.points} points`"
            >+{{ item.points }}</span
          >
        </span>
      </button>
    </li>
  </ul>
</template>

<script setup lang="ts">
import { VcStatus } from "@vc-shell/framework/ui";
import type { Severity } from "../api";
import { severityVariant } from "../format";

export interface FindingListItem {
  id: string;
  title: string;
  severity: Severity;
  asset: string;
  owner?: string;
  due?: string;
  pastDue?: boolean;
  regressed?: boolean;
  points?: number;
}

defineProps<{ items: FindingListItem[]; activeId?: string }>();
defineEmits<{ (e: "open", id: string): void }>();
</script>

<style lang="scss">
[dir] .sp-findings {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;

  &__row {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 10px 12px 10px 0;
    background: transparent;
    border: 0;
    border-bottom: 1px solid var(--border-default, #ebebeb);
    text-align: start;
    cursor: pointer;
    color: inherit;
    font: inherit;
    min-height: 52px;

    &:hover {
      background: var(--bg-subtle, #fafafa);
    }

    &:focus-visible {
      outline: 2px solid var(--color-primary-500, #319ed4);
      outline-offset: -2px;
    }

    &--active {
      background: var(--bg-row-selected, #eaf5fc);
    }
  }

  li:last-child &__row {
    border-bottom: 0;
  }

  &__stripe {
    align-self: stretch;
    width: 4px;
    border-radius: 0 3px 3px 0;
    flex: none;
    background: var(--color-info-400, #5db4dc);

    &--critical {
      background: var(--color-danger-500, #ff4a4a);
    }

    &--high {
      background: var(--color-danger-300, #ff8a8a);
    }

    &--medium {
      background: var(--color-warning-500, #f0ad4e);
    }
  }

  &__main {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  &__title {
    font-weight: 600;
    color: var(--fg-strong, #171717);
    overflow-wrap: anywhere;
  }

  &__meta {
    font-size: 12px;
    color: var(--fg-2, #737373);
    display: flex;
    flex-wrap: wrap;
    gap: 4px;

    // the separator ends the item before it, so a wrapped line never starts with a dot
    > span:not(:last-child)::after {
      content: " ·";
    }
  }

  &__late {
    color: var(--color-danger-600, #ed2020);
    font-weight: 600;
  }

  &__tags {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    justify-content: flex-end;
    flex: none;
    max-width: 45%;
  }

  &__points {
    font-size: 12px;
    font-weight: 700;
    color: var(--color-success-600, #357a50);
    font-variant-numeric: tabular-nums;
  }
}
</style>
