// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, test } from 'vitest';
import { Field } from '../../app/components/ui/field';

afterEach(cleanup);

describe('Field', () => {
  test('label, help text and errors are linked for assistive technology', () => {
    render(<Field id="email" name="email" label="E-mail address" description="We never share it." errors={['Enter an e-mail address.']} />);
    const input = screen.getByLabelText('E-mail address');
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(input).toHaveAccessibleDescription('We never share it. Enter an e-mail address.');
  });

  test('without errors the field is not marked invalid', () => {
    render(<Field id="name" name="name" label="Name" />);
    expect(screen.getByLabelText('Name')).not.toHaveAttribute('aria-invalid');
  });
});
