import { ChangePasswordPage, ForgotPassword, Login, ResetPassword } from "@vc-shell/framework";
import { createRouter, createWebHashHistory, type RouteRecordRaw } from "vue-router";
import App from "./App.vue";

const logo = `${import.meta.env.BASE_URL}logo.svg`;

const routes: RouteRecordRaw[] = [
  {
    path: "/",
    component: App,
    name: "App",
    meta: { root: true },
    // the blades add their own routes under this one (/security-posture, /security-findings, ...)
    children: [{ path: "", name: "Home", redirect: "/security-posture" }],
  },
  { name: "Login", path: "/login", component: Login, props: () => ({ logo, title: "Security Posture" }) },
  { name: "ForgotPassword", path: "/forgot-password", component: ForgotPassword, props: () => ({ logo }) },
  {
    name: "ResetPassword",
    path: "/resetpassword",
    component: ResetPassword,
    props: (route) => ({ userId: route.query.userId, token: route.query.token, userName: route.query.userName, logo }),
  },
  {
    name: "ChangePassword",
    path: "/changepassword",
    component: ChangePasswordPage,
    meta: { forced: true },
    props: (route) => ({ forced: route.meta.forced, logo }),
  },
];

export const router = createRouter({
  history: createWebHashHistory(import.meta.env.BASE_URL),
  routes,
});
