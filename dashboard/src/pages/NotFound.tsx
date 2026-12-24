import { Link } from 'react-router-dom';
import { ShieldAlert } from 'lucide-react';
import { EmptyState } from '@/components/domain/states';

export function NotFound() {
  return (
    <EmptyState title="Page not found" className="py-24">
      <Link to="/" className="text-accent underline-offset-2 hover:underline">
        Back to overview
      </Link>
    </EmptyState>
  );
}

export function Forbidden() {
  return (
    <EmptyState title="Your role cannot open this page" icon={<ShieldAlert className="size-4" />} className="py-24">
      The API restricts this data to other roles. Ask an admin if you need access.
    </EmptyState>
  );
}
