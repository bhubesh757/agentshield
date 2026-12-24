import { Bot, FileCode2, FlaskConical, Inbox, LayoutDashboard, Network, ScrollText, Search, Settings, Wrench, type LucideIcon } from 'lucide-react';
import type { Role } from '@/api/schemas';

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  roles: Role[];
  group: 'Monitor' | 'Inventory' | 'Govern' | 'Analyze' | 'System';
}

const ALL: Role[] = ['admin', 'approver', 'analyst'];
const READERS: Role[] = ['admin', 'analyst'];

/** Role-to-page map follows docs/api-contract.md endpoint roles. */
export const NAV: NavItem[] = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, roles: ALL, group: 'Monitor' },
  { to: '/approvals', label: 'Approval Queue', icon: Inbox, roles: ['approver', 'admin', 'analyst'], group: 'Monitor' },
  { to: '/audit', label: 'Audit Explorer', icon: ScrollText, roles: READERS, group: 'Monitor' },
  { to: '/agents', label: 'Agents', icon: Bot, roles: ALL, group: 'Inventory' },
  { to: '/tools', label: 'MCP Tools', icon: Wrench, roles: ALL, group: 'Inventory' },
  { to: '/graph', label: 'Permission Graph', icon: Network, roles: ALL, group: 'Inventory' },
  { to: '/policies', label: 'Policies', icon: FileCode2, roles: READERS, group: 'Govern' },
  { to: '/evaluations', label: 'Evaluations', icon: FlaskConical, roles: READERS, group: 'Govern' },
  { to: '/investigations', label: 'Investigations', icon: Search, roles: READERS, group: 'Analyze' },
  { to: '/settings', label: 'Settings', icon: Settings, roles: ALL, group: 'System' },
];
