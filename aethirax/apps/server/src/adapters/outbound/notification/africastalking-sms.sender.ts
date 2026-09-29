/**
 * Africa's Talking SMS adapter for phone OTP delivery.
 * Uses the official africastalking npm package.
 */
import type { ISmsSender } from '../../../ports/outbound/index.js';
import { logger } from '../../../infrastructure/logger.js';

interface ATConfig {
  apiKey: string;
  username: string;
  senderId?: string;
}

interface ATSmsService {
  send(options: {
    to: string[];
    message: string;
    from?: string;
  }): Promise<{
    SMSMessageData: {
      Message: string;
      Recipients: Array<{
        statusCode: number;
        number: string;
        status: string;
        cost: string;
      }>;
    };
  }>;
}

interface ATClient {
  SMS: ATSmsService;
}

export class AfricasTalkingSmsSender implements ISmsSender {
  private readonly sms: ATSmsService;
  private readonly senderId: string | undefined;

  constructor(config: ATConfig) {
    const AfricasTalking = require('africastalking') as (creds: { apiKey: string; username: string }) => ATClient;
    const client = AfricasTalking({
      apiKey: config.apiKey,
      username: config.username,
    });
    this.sms = client.SMS;
    this.senderId = config.senderId || undefined;
  }

  async sendOtp(phoneNumber: string, otp: string): Promise<void> {
    const message = `Your ${process.env['EMAIL_FROM_NAME'] ?? 'Aethirax'} verification code is: ${otp}. Valid for 10 minutes. Do not share this code.`;

    try {
      const response = await this.sms.send({
        to: [phoneNumber],
        message,
        ...(this.senderId && { from: this.senderId }),
      });

      const recipient = response.SMSMessageData.Recipients[0];

      if (!recipient || recipient.statusCode !== 101) {
        logger.error(
          { recipient, phoneNumber: phoneNumber.slice(0, -4) + '****' },
          '[SMS] Failed to deliver OTP',
        );
        throw new Error(`SMS delivery failed: ${recipient?.status ?? 'unknown error'}`);
      }

      logger.debug(
        { phoneNumber: phoneNumber.slice(0, -4) + '****' },
        '[SMS] OTP delivered successfully',
      );
    } catch (err) {
      logger.error({ err }, '[SMS] AfricasTalking error');
      throw err;
    }
  }
}
