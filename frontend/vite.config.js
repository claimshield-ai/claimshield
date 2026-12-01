import { defineConfig } from 'vite';
export default defineConfig({server:{host:'0.0.0.0',allowedHosts:['localhost','.trycloudflare.com'],proxy:{'/api':{target:process.env.API_PROXY_TARGET || 'http://localhost:5050',changeOrigin:true},'/health':{target:process.env.API_PROXY_TARGET || 'http://localhost:5050',changeOrigin:true}}}});
