// SPDX-License-Identifier: AGPL-3.0-only

import { defineConfig } from "astro/config";
import sitemap from "@astrojs/sitemap";
import starlight from "@astrojs/starlight";
import starlightSidebarTopics from "starlight-sidebar-topics";

const site = process.env.DOCS_SITE_URL || "https://docs.fileos.app";
// The path the site is served under, such as /<repository> on GitHub Pages.
const base = process.env.DOCS_BASE || undefined;
const defaultLocale = "en-us";
const locales = {
  "en-us": { label: "English", lang: "en-US" },
  "zh-cn": { label: "简体中文", lang: "zh-CN" },
};

// A topic label in every language, keyed by language tag.
const t = (en, zh) => ({ "en-US": en, "zh-CN": zh });

// One page in a sidebar: its slug (without the locale) and its labels.
const page = (slug, en, zh) => ({
  slug,
  label: en,
  translations: { "zh-CN": zh },
});

const group = (en, zh, items) => ({
  label: en,
  translations: { "zh-CN": zh },
  items,
});

// One manual per audience, switched at the top of the sidebar.
const topics = [
  {
    id: "user",
    label: t("User manual", "用户手册"),
    link: "/user/",
    icon: "seti:folder",
    items: [page("user", "Overview", "概览")],
  },
  {
    id: "admin",
    label: t("Administration manual", "管理手册"),
    link: "/admin/",
    icon: "setting",
    items: [page("admin", "Running a node", "运行节点")],
  },
  {
    id: "dev",
    label: t("Developer manual", "开发者手册"),
    link: "/dev/",
    icon: "seti:rust",
    items: [
      page("dev", "Overview", "概览"),
      page("dev/contributing", "Contributing", "参与贡献"),
      page("dev/fileos", "Architecture: fileOS", "架构：fileOS"),
      page(
        "dev/selfhost",
        "Self-hosting: authority, access and accounts",
        "自托管：权威、访问与账号",
      ),
      page("dev/web", "fileos.app: how it is built", "fileos.app：怎样构建"),
      page("dev/identity", "Identity and finding nodes", "身份与查找节点"),
      page("dev/http", "HTTP and the browser", "HTTP 与浏览器"),
      page(
        "dev/data",
        "Data: sync, conflicts, storage and keys",
        "数据：同步、冲突、存储与密钥",
      ),
      page(
        "dev/access",
        "The model: spaces, grants and views",
        "模型：空间、授权与视图",
      ),
      page("dev/dirs", "Files and dirs: one tree", "文件与目录：一棵树"),
      page("dev/workers", "Apps as workers", "App 作为 Worker"),
      page("dev/app-data", "Data in apps: good patterns", "App 数据的最佳实践"),
      page("dev/apps", "Writing apps and engines", "编写 App 和引擎"),
      page("dev/prior-art", "Projects to learn from", "值得学习的项目"),
    ],
  },
];

export default defineConfig({
  site,
  base,
  integrations: [
    sitemap({
      filter: (url) => new URL(url).pathname !== "/",
      i18n: {
        defaultLocale,
        locales: Object.fromEntries(
          Object.entries(locales).map(([path, { lang }]) => [path, lang]),
        ),
      },
    }),
    starlight({
      title: "fileOS",
      defaultLocale,
      locales,
      plugins: [
        // The landing page of each language introduces all three manuals.
        starlightSidebarTopics(topics, { exclude: ["/en-us", "/zh-cn"] }),
      ],
    }),
  ],
});
