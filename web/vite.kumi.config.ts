import path from "path";
import {mergeConfig, type Plugin} from "vite";
import upstreamConfig from "./vite.config";

const mainEntry = path.resolve(__dirname, "src/main.tsx");
const kumiApp = path.resolve(__dirname, "src/kumi/KumiApp.tsx");

function resolveKumiApp(): Plugin {
  return {
    name: "kumi-app",
    enforce: "pre",
    resolveId(source, importer) {
      if (source === "./App" && importer && path.resolve(importer) === mainEntry) {
        return kumiApp;
      }
      return null;
    },
  };
}

export default mergeConfig(upstreamConfig, {
  plugins: [resolveKumiApp()],
});
