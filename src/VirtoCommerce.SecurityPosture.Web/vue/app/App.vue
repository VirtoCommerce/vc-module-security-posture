<template>
  <VcApp :is-ready="isAuthenticated" :logo="logo" title="Security Posture" :version="version" />
</template>

<script lang="ts" setup>
import { useUser, VcApp } from "@vc-shell/framework";

const logo = `${import.meta.env.BASE_URL}logo.svg`;
const version = import.meta.env.PACKAGE_VERSION;
// reactive: the shell shows as soon as the user is signed in, also right after a forced password change
const { isAuthenticated } = useUser();
</script>
