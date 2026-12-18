import { Dial } from "./dial"
import { UdpNatFields } from "./inbounds"

export const EpTypes = {
  Wireguard: 'wireguard',
  Warp: 'warp',
}

type EpType = typeof EpTypes[keyof typeof EpTypes]

interface EndpointBasics {
  id: number
  type: EpType
  tag: string
}

export interface WgPeer {
  address: string
  port: number
  public_key: string
  pre_shared_key?: string
  allowed_ips?: string[]
  persistent_keepalive_interval?: number
  reserved?: number[]
}

export interface WireGuard extends EndpointBasics, Dial, UdpNatFields {
  system?: boolean
  name?: string
  mtu?: number
  address: string[]
  private_key: string
  listen_port: number
  peers: WgPeer[]
  udp_timeout?: string
  workers?: number
  ext: any
}

export interface Warp extends WireGuard {}

type InterfaceMap = {
  [Key in keyof typeof EpTypes]: {
    type: string
    [otherProperties: string]: any // You can add other properties as needed
  }
}

// Create union type from InterfaceMap
export type Endpoint = InterfaceMap[keyof InterfaceMap]

// Create defaultValues object dynamically
const defaultValues: Record<EpType, Endpoint> = {
  // No `ext` here on purpose: EndpointDrawer seeds it at each use site, since an
  // endpoint loaded from the API may not carry one either.
  wireguard: { type: EpTypes.Wireguard, address: ['10.0.0.2/32','fe80::2/128'], private_key: '', listen_port: 0 },
  warp: { type: EpTypes.Warp, address: [], private_key: '', listen_port: 0, mtu: 1420, peers: [{ address: '', port: 0, public_key: ''}] },
}

export function createEndpoint<T extends Endpoint>(type: string,json?: Partial<T>): Endpoint {
  // Deep copy: a shallow spread hands every new endpoint the very same nested
  // address and peers arrays, so filling in one form rewrites the defaults the
  // next one starts from. The clone is annotated because spreading JSON.parse's
  // `any` would make the literal `any` too and stop TypeScript from checking it.
  const base: Endpoint = JSON.parse(JSON.stringify(defaultValues[type] ?? {}))
  const defaultObject: Endpoint = { ...base, ...(json || {}) }
  return defaultObject
}