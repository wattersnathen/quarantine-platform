import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  reactStrictMode: true,
  allowedDevOrigins: ['127.0.0.1', 'localhost'],
  agentRules: false,
  experimental: {
    agentUpgrade: false,
  },
};

export default nextConfig;
