// Extensión del subagente content-strategist (spec 107): la carga su frontmatter en .pi/agents/.
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

import { mountFileAgent } from "./file-agent.ts";

export default (pi: ExtensionAPI) => mountFileAgent(pi, "content-strategist", "content");
