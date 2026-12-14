import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
    analyze,
    scanText,
    auditPermissions,
    passwordCheck,
    urlCheck,
} from '../web/core.js';

test('a demo recruitment fee and OTP request triggers high concern', () => {
    const result = analyze({
        text: 'Internship shortlisted. Pay a registration fee urgently. Share OTP.',
    });
    assert.equal(result.level, 'High concern');
    assert.ok(result.findings.length >= 2);
});

test('unsupported URL schemes are rejected', () => {
    assert.equal(urlCheck('file:///sample.txt').valid, false);
});

test('text scanning detects sample email addresses without returning the value', () => {
    const result = scanText('Example: demo@example.com');
    assert.equal(result.find(item => item.label === 'Email address').count, 1);
    assert.ok(!JSON.stringify(result).includes('demo@example.com'));
});

test('selected permission names and weak sample patterns are flagged', () => {
    assert.ok(auditPermissions('{"permissions":["clipboardRead"]}').length > 0);
    assert.equal(passwordCheck('password123').level, 'Weak indicators');
});
