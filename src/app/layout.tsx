import type { Metadata } from 'next'
import './globals.css'

export const metadata: Metadata = {
  title: 'ScopeGate — MCP Security & Least-Privilege Policy Workbench',
  description:
    'Deterministic MCP tool manifest analyzer, toxic capability graph, least-privilege policy diff generator, and multi-tenant PostgreSQL RLS audit workbench on AWS Amplify Gen 3.',
}

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode
}>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  )
}
