/**
 * Zod input schemas for all HTTP routes.
 * All user input is validated at the boundary before touching domain logic.
 */
import { z } from 'zod';

// ---------------------------------------------------------------------------
// Auth Schemas
// ---------------------------------------------------------------------------

export const signupSchema = z.object({
  email: z.string().email('Invalid email address'),
  password: z.string().min(8, 'Password must be at least 8 characters').max(128),
  first_name: z.string().min(1, 'First name is required').max(100).trim(),
  last_name: z.string().min(1, 'Last name is required').max(100).trim(),
  remember_me: z.boolean().optional().default(false),
});

export const loginSchema = z.object({
  email: z.string().email('Invalid email address'),
  password: z.string().min(1, 'Password is required').max(128),
  remember_me: z.boolean().optional().default(false),
});

// ---------------------------------------------------------------------------
// Email Verification Schemas
// ---------------------------------------------------------------------------

export const otpConfirmSchema = z.object({
  otp: z
    .string()
    .length(6, 'OTP must be exactly 6 digits')
    .regex(/^\d{6}$/, 'OTP must contain only digits'),
});

// ---------------------------------------------------------------------------
// Password Reset Schemas
// ---------------------------------------------------------------------------

export const passwordResetRequestSchema = z.object({
  email: z.string().email('Invalid email address'),
});

export const passwordResetConfirmSchema = z.object({
  email: z.string().email('Invalid email address'),
  otp: z.string().length(6).regex(/^\d{6}$/),
  new_password: z.string().min(8).max(128),
});

export const changePasswordSchema = z.object({
  current_password: z.string().min(1, 'Current password is required').max(128),
  new_password: z.string().min(8, 'New password must be at least 8 characters').max(128),
});

// ---------------------------------------------------------------------------
// MFA / Step-up Schemas (Priority 11)
// ---------------------------------------------------------------------------

export const stepUpSchema = z.object({
  password: z.string().min(1, 'Password is required').max(128),
  mfa_code: z.string().min(6).max(40).optional(),
});

export const mfaVerifySchema = z.object({
  pre_auth_token: z.string().min(1, 'Pre-auth token is required'),
  code: z.string().min(6).max(40),
  remember_me: z.boolean().optional().default(false),
});

export const totpActivateSchema = z.object({
  code: z.string().length(6, 'Code must be exactly 6 digits').regex(/^\d{6}$/, 'Code must contain only digits'),
});

// ---------------------------------------------------------------------------
// OAuth Schemas
// ---------------------------------------------------------------------------

export const oauthCallbackSchema = z.object({
  code: z.string().min(1, 'Authorization code is required'),
  state: z.string().min(1, 'State parameter is required'),
  error: z.string().optional(),
  error_description: z.string().optional(),
});

export const oauthProviderSchema = z.enum(['google', 'github'], {
  error: () => 'Unsupported OAuth provider. Supported: google, github',
});

// ---------------------------------------------------------------------------
// Phone Verification Schemas
// ---------------------------------------------------------------------------

export const sendPhoneVerificationSchema = z.object({
  phone_number: z
    .string()
    .min(1, 'Phone number is required')
    .regex(/^[+\d\s\-()]{7,20}$/, 'Invalid phone number format')
    .optional(),
});

// ---------------------------------------------------------------------------
// Profile Schemas
// ---------------------------------------------------------------------------

export const updateProfileSchema = z
  .object({
    first_name: z.string().min(1).max(100).trim().optional(),
    last_name: z.string().min(1).max(100).trim().optional(),
    username: z
      .string()
      .min(3, 'Username must be at least 3 characters')
      .max(30, 'Username must be at most 30 characters')
      .regex(/^[a-zA-Z0-9_]+$/, 'Username can only contain letters, numbers, and underscores')
      .optional(),
    avatar_url: z.string().url('Invalid URL').max(500).optional().nullable(),
  })
  .refine((data) => Object.keys(data).length > 0, {
    message: 'At least one field must be provided',
  });

export const updatePhoneSchema = z.object({
  phone_number: z
    .string()
    .min(7, 'Invalid phone number')
    .max(20)
    .regex(/^[+\d\s\-()]{7,20}$/, 'Invalid phone number format'),
});

export const updateEmailSchema = z.object({
  new_email: z.string().email('Invalid email address'),
  password: z.string().min(1, 'Password is required for email changes').max(128),
});

export const confirmEmailChangeSchema = z.object({
  otp: z.string().length(6, 'OTP must be 6 digits').regex(/^\d{6}$/, 'OTP must be numeric'),
});

// ---------------------------------------------------------------------------
// Pagination
// ---------------------------------------------------------------------------

export const paginationSchema = z.object({
  page: z.coerce.number().int().positive().default(1),
  page_size: z.coerce.number().int().min(1).max(100).default(20),
});
