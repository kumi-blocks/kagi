import path from "path";
import {mergeConfig, type Plugin} from "vite";
import upstreamConfig from "./vite.config";

const src = path.resolve(__dirname, "src");
const kumiDir = path.join(src, "kumi");
const mainEntry = path.join(src, "main.tsx");
const kumiApp = path.join(kumiDir, "KumiApp.tsx");

const kumiReplacements: Record<string, string> = {
  [path.join(src, "Conf.ts")]: path.join(kumiDir, "KumiConf.ts"),
  [path.join(src, "lib/setting.tsx")]: path.join(kumiDir, "KumiSetting.tsx"),
  [path.join(src, "hooks/use-application-chrome.ts")]: path.join(kumiDir, "KumiApplicationChrome.ts"),
  [path.join(src, "components/layout/PoweredBy.tsx")]: path.join(kumiDir, "KumiFooter.tsx"),
  [path.join(src, "components/common/CloudPromo.tsx")]: path.join(kumiDir, "KumiCloudPromo.tsx"),
  [path.join(src, "lib/password-checker.tsx")]: path.join(kumiDir, "KumiPasswordChecker.tsx"),
  [path.join(src, "components/user/CasdoorAppConnector.tsx")]: path.join(kumiDir, "KumiAppConnector.tsx"),
};

const kumiIndexHtml: Array<[string | RegExp, string]> = [
  ['<link rel="icon" href="https://cdn.casbin.org/img/favicon.png" />', '<link rel="icon" href="/favicon.svg" type="image/svg+xml" />'],
  ['<link rel="apple-touch-icon" href="https://cdn.casbin.org/img/favicon.png" />', '<link rel="apple-touch-icon" href="/favicon.svg" />'],
  ['<link rel="manifest" href="https://cdn.casbin.org/site/casdoor/manifest.json" />', ""],
  [/<meta name="description" content="[^"]*" \/>/, '<meta name="description" content="Kumi" />'],
  ["<title>Casdoor</title>", "<title>Kumi</title>"],
  ['show("Casdoor failed to load", "Could not load: "', 'show("The page failed to load", "Could not load: "'],
  ['show("Casdoor failed to load", event', 'show("The page failed to load", event'],
  ['show("Casdoor is taking too long to load", "")', 'show("The page is taking too long to load", "")'],
  ["Your browser may be too old to run Casdoor.", "Your browser may be too old to open this page."],
];

function rewriteIndexHtml(html: string): string {
  let out = html;
  for (const [from, to] of kumiIndexHtml) {
    const found = typeof from === "string" ? out.includes(from) : from.test(out);
    if (!found) {
      throw new Error(`kumi: index.html no longer has ${from}; update kumiIndexHtml in vite.kumi.config.ts`);
    }
    out = typeof from === "string" ? out.split(from).join(to) : out.replace(from, to);
  }
  return out.split("casdoor-boot").join("kumi-boot").replace(/<!--[\s\S]*?-->/g, "");
}

function resolveKumiModules(): Plugin {
  return {
    name: "kumi-modules",
    enforce: "pre",
    async resolveId(source, importer, options) {
      if (!importer) {
        return null;
      }
      const from = path.resolve(importer.split("?")[0]);
      if (source === "./App" && from === mainEntry) {
        return kumiApp;
      }
      if (from.startsWith(kumiDir + path.sep)) {
        return null;
      }
      const resolved = await this.resolve(source, importer, {...options, skipSelf: true});
      return resolved ? (kumiReplacements[resolved.id.split("?")[0]] ?? null) : null;
    },
    transformIndexHtml: {
      order: "pre",
      handler: rewriteIndexHtml,
    },
  };
}

export default mergeConfig(upstreamConfig, {
  plugins: [resolveKumiModules()],
});
