import axios from 'axios';

const client = axios.create({
    baseURL: '/api/',
    xsrfCookieName: 'tt_csrf',
    xsrfHeaderName: 'X-CSRFToken',
    timeout: 15000,
});

// A background refresh must not extend an unattended session.
let active = false;
for (const event of ['pointerdown', 'keydown', 'wheel', 'touchstart']) {
    window.addEventListener(event, () => { active = true; }, { passive: true });
}
client.interceptors.request.use(config => {
    if (config.method === 'get' && !active) config.headers['X-Passive-Poll'] = '1';
    if (!['health/', 'auth/status/'].includes(config.url)) active = false;
    return config;
});
client.interceptors.response.use(undefined, err => {
    if (err.response?.status === 403 && !err.config.url.startsWith('auth/')) {
        window.dispatchEvent(new Event('session-check'));
    }
    return Promise.reject(err);
});

export const toMessage = (err) => err.response?.data?.error || err.message || 'Request failed.';
export const toHint = (err) => err.response?.data?.hint || null;

const get = (path, params) => client.get(path, { params }).then(res => res.data);
const post = (path, body = {}) => client.post(path, body).then(res => res.data);

export const api = {
    health: () => get('health/'),
    authStatus: () => get('auth/status/'),
    authSetup: (username, password) => post('auth/setup/', { username, password }),
    authLogin: (username, password, totp_code) => post('auth/login/', { username, password, totp_code }),
    authLogout: () => post('auth/logout/'),
    dashboard: () => get('dashboard/'),
    interfaces: () => get('interfaces/'),
    sockets: () => get('sockets/'),
    analytics: () => get('analytics/'),
    audit: (limit) => get('audit/', { limit }),
    settings: () => get('settings/'),
    updateSettings: (patch) => client.put('settings/', patch).then(res => res.data),
    changePassword: (current_password, new_password) => post('settings/password/', { current_password, new_password }),
    totpSetup: () => post('settings/totp/setup/'),
    totpEnable: (code) => post('settings/totp/enable/', { code }),
    totpDisable: (password) => post('settings/totp/disable/', { password }),
    captureStatus: () => get('capture/status/'),
    captureStart: (iface, bpf_filter) => post('capture/start/', { interface: iface, bpf_filter }),
    capturePause: (paused) => post('capture/pause/', { paused }),
    captureStop: () => post('capture/stop/'),
    captureClear: () => post('capture/clear/'),
    capturePackets: (filter, limit) => get('capture/packets/', { filter, limit, latest: 1 }),
    capturePacketDetail: (no) => get('capture/packets/' + no + '/'),
    followStream: (stream_id) => get('capture/stream/', { stream_id }),
    validateDisplayFilter: (filter) => post('capture/filter/validate/', { filter }),
};
