import {
  Activity,
  AppWindow,
  Boxes,
  Briefcase,
  Cpu,
  Database,
  Globe,
  HardDriveDownload,
  Layers,
  Network,
  Server,
  Shield,
} from 'lucide-react';

export interface LayerIconProps {
  name: string;
  size?: number;
}

/**
 * Shared semantic icon mapper for the 11 built-in infrastructure layers.
 */
export function LayerIcon({ name, size = 14 }: LayerIconProps) {
  switch (name) {
    case 'server':
      return <Server size={size} aria-hidden="true" data-layer-icon={name} />;
    case 'network':
      return <Network size={size} aria-hidden="true" data-layer-icon={name} />;
    case 'cpu':
      return <Cpu size={size} aria-hidden="true" data-layer-icon={name} />;
    case 'boxes':
      return <Boxes size={size} aria-hidden="true" data-layer-icon={name} />;
    case 'app-window':
      return <AppWindow size={size} aria-hidden="true" data-layer-icon={name} />;
    case 'database':
      return <Database size={size} aria-hidden="true" data-layer-icon={name} />;
    case 'shield':
      return <Shield size={size} aria-hidden="true" data-layer-icon={name} />;
    case 'activity':
      return <Activity size={size} aria-hidden="true" data-layer-icon={name} />;
    case 'hard-drive-download':
      return <HardDriveDownload size={size} aria-hidden="true" data-layer-icon={name} />;
    case 'globe':
      return <Globe size={size} aria-hidden="true" data-layer-icon={name} />;
    case 'briefcase':
      return <Briefcase size={size} aria-hidden="true" data-layer-icon={name} />;
    default:
      return <Layers size={size} aria-hidden="true" data-layer-icon={name || 'layers'} />;
  }
}
