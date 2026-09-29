import { UAParser } from 'ua-parser-js';
import type { DeviceInfo } from '../domain/device.js';
import type { IDeviceParser } from '../application/session.service.js';

/** ua-parser-js 1.x (MIT). v2 is AGPL-licensed and must not be used. */
export class UaParserDeviceParser implements IDeviceParser {
  parse(userAgent: string): DeviceInfo {
    if (!userAgent) return { browser: null, os: null, deviceType: 'other', label: 'Unknown device' };
    const result = new UAParser(userAgent.slice(0, 512)).getResult();
    const browser = result.browser.name ?? null;
    const os = result.os.name ?? null;
    const type = result.device.type;
    const deviceType: DeviceInfo['deviceType'] = type === 'mobile' ? 'mobile' : type === 'tablet' ? 'tablet' : type === undefined ? 'desktop' : 'other';
    const label = browser && os ? `${browser} on ${os}` : browser ?? os ?? 'Unknown device';
    return { browser, os, deviceType, label };
  }
}
