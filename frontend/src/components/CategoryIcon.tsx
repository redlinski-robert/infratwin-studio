import {
  Activity,
  Box,
  Boxes,
  BrainCircuit,
  Briefcase,
  Building2,
  Cpu,
  Database,
  GitBranch,
  HardDrive,
  KeyRound,
  Laptop,
  Layers,
  MessageSquare,
  Network,
  Server,
  Shield,
  Terminal,
  Zap,
} from 'lucide-react';

export function CategoryIcon({
  category,
  size = 15,
}: {
  category: string;
  size?: number;
}) {
  switch (category) {
    case 'Basic':
      return <Boxes size={size} />;
    case 'Compute':
      return <Server size={size} />;
    case 'Operating system':
      return <Terminal size={size} />;
    case 'Database':
      return <Database size={size} />;
    case 'Cache':
      return <Zap size={size} />;
    case 'Application':
      return <Box size={size} />;
    case 'Network':
      return <Network size={size} />;
    case 'Platform':
      return <Layers size={size} />;
    case 'Storage':
      return <HardDrive size={size} />;
    case 'Messaging':
      return <MessageSquare size={size} />;
    case 'Security':
      return <Shield size={size} />;
    case 'Identity & IAM':
      return <KeyRound size={size} />;
    case 'DevOps & CI/CD':
      return <GitBranch size={size} />;
    case 'AI & Analytics':
      return <BrainCircuit size={size} />;
    case 'Enterprise Apps':
      return <Building2 size={size} />;
    case 'Endpoints & OT':
      return <Laptop size={size} />;
    case 'Observability':
      return <Activity size={size} />;
    case 'Business':
      return <Briefcase size={size} />;
    default:
      return <Cpu size={size} />;
  }
}
