import react from '@vitejs/plugin-react';
import { brotliCompressSync, constants, gzipSync } from 'node:zlib';
import { defineConfig, loadEnv, type Plugin } from 'vite';

/**
 * Writes a `.br` and a `.gz` copy of each script and stylesheet. The gateway
 * embeds them and answers with the one a browser accepts
 * (`gateway/src/admin_ui.rs`).
 */
function precompress(): Plugin {
  return {
    name: 'greengateway-precompress',
    apply: 'build',
    enforce: 'post',
    generateBundle(_options, bundle) {
      for (const file of Object.values(bundle)) {
        if (!/\.(css|js)$/.test(file.fileName)) continue;
        const source = Buffer.from(file.type === 'chunk' ? file.code : file.source);
        this.emitFile({
          type: 'asset',
          fileName: `${file.fileName}.br`,
          source: brotliCompressSync(source, {
            params: { [constants.BROTLI_PARAM_SIZE_HINT]: source.length },
          }),
        });
        this.emitFile({
          type: 'asset',
          fileName: `${file.fileName}.gz`,
          source: gzipSync(source, { level: 9 }),
        });
      }
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  const backendTarget =
    env.GREENGATEWAY_BACKEND_URL || 'http://127.0.0.1:8080';

  return {
    base: '/admin/',
    plugins: [react(), precompress()],
    server: {
      host: '127.0.0.1',
      port: 5173,
      proxy: {
        '/v1/admin': {
          target: backendTarget,
          changeOrigin: true,
        },
      },
    },
  };
});
