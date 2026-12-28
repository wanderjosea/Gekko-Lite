// Extensión del subagente knowledge-curator (spec 107): la carga su frontmatter en .pi/agents/.
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

import { mountFileAgent } from "./file-agent.ts";

export default (pi: ExtensionAPI) => mountFileAgent(pi, "knowledge-curator", "kb");
