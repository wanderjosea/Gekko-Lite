declare module "@earendil-works/pi-coding-agent" {
  export type ExtensionAPI = any;
  export type ExtensionContext = any;
  export type ExtensionCommandContext = any;
  export type ToolCallEvent = any;
  export type ToolResultEvent = any;
  export const keyHint: (...args: any[]) => any;
  export const keyText: (...args: any[]) => any;
  export const rawKeyHint: (...args: any[]) => any;
}

declare module "@earendil-works/pi-tui" {
  export const truncateToWidth: (...args: any[]) => any;
}

declare module "@sinclair/typebox" {
  export const Type: any;
  export type Static<T> = any;
}

declare module "typebox" {
  export const Type: any;
  export type Static<T> = any;
}
