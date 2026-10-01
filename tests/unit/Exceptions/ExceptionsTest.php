<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\ConfigException;
use Tehsmtp\DeliveryUnknownException;
use Tehsmtp\MessageException;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Reply;
use Tehsmtp\Result;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\TehsmtpException;
use Tehsmtp\UsageException;

/** A Result without running its constructor: enough for type checks, until the Mailer track exists. */
$result = static function (): Result {
    if (!\class_exists(Result::class)) {
        skip('Result is not implemented yet (src/Mailer.php)');
    }
    return (new \ReflectionClass(Result::class))->newInstanceWithoutConstructor();
};

test('the exception hierarchy is flat (§2.3): SPL parents, one marker interface, all final', function (): void {
    $parents = [
        SmtpException::class => \RuntimeException::class,
        DeliveryUnknownException::class => \RuntimeException::class,
        MessageException::class => \InvalidArgumentException::class,
        ConfigException::class => \LogicException::class,
        UsageException::class => \LogicException::class,
    ];
    foreach ($parents as $class => $parent) {
        $reflection = new \ReflectionClass($class);
        Assert::same($parent, $reflection->getParentClass()->getName(), $class);
        Assert::true($reflection->implementsInterface(TehsmtpException::class), $class);
        Assert::true($reflection->isFinal(), $class);
    }
    Assert::true((new \ReflectionClass(TehsmtpException::class))->isSubclassOf(\Throwable::class));
});

test('DeliveryUnknownException is a SIBLING of SmtpException, so catch (SmtpException) never catches it (I7)', function (): void {
    Assert::false(\is_subclass_of(DeliveryUnknownException::class, SmtpException::class));
    Assert::false(\is_subclass_of(SmtpException::class, DeliveryUnknownException::class));
});

test('SmtpException carries its classification, with the documented defaults', function (): void {
    $previous = new \RuntimeException('cause');
    $e = new SmtpException('connection refused', Reason::Connect, Outcome::Transient, Stage::Connect, Scope::Session, previous: $previous);
    Assert::same('connection refused', $e->getMessage());
    Assert::same(0, $e->getCode());
    Assert::same(Reason::Connect, $e->reason);
    Assert::same(Outcome::Transient, $e->outcome);
    Assert::same(Stage::Connect, $e->stage);
    Assert::same(Scope::Session, $e->scope);
    Assert::same(null, $e->command);
    Assert::same(null, $e->reply);
    Assert::same(null, $e->result);
    Assert::false($e->retrySafe);
    Assert::false($e->connectionUsable);
    Assert::same([], $e->details);
    Assert::same([], $e->transcript);
    Assert::same($previous, $e->getPrevious());
    Assert::true($e->isTransient());
    Assert::false($e->isPermanent());
    Assert::false($e->isClientError(), 'no reply: not a client error');
});

test('SmtpException::isPermanent and the full constructor', function (): void {
    $e = new SmtpException('rejected', Reason::Rejected, Outcome::Permanent, Stage::Mail, Scope::Transaction,
        command: 'MAIL FROM:<a@example.com> SIZE=100', connectionUsable: true,
        details: ['hint' => 'x', 'phpWarnings' => ['w']], transcript: ['C: MAIL FROM:<a@example.com> SIZE=100', 'S: 550 no']);
    Assert::true($e->isPermanent());
    Assert::false($e->isTransient());
    Assert::same('MAIL FROM:<a@example.com> SIZE=100', $e->command);
    Assert::true($e->connectionUsable);
    Assert::same(['hint' => 'x', 'phpWarnings' => ['w']], $e->details);
    Assert::count(2, $e->transcript);
});

test('SmtpException refuses the Success and Unknown outcomes, and retrySafe without Transient (library bugs)', function (): void {
    foreach ([Outcome::Success, Outcome::Unknown] as $outcome) {
        Assert::throws(\LogicException::class,
            fn () => new SmtpException('x', Reason::Protocol, $outcome, Stage::Final, Scope::Transaction), null, $outcome->name);
    }
    Assert::throws(\LogicException::class,
        fn () => new SmtpException('x', Reason::Auth, Outcome::Permanent, Stage::Auth, Scope::Session, retrySafe: true), null, 'retrySafe');
    $ok = new SmtpException('x', Reason::Local, Outcome::Transient, Stage::Prepare, Scope::Transaction, retrySafe: true);
    Assert::true($ok->retrySafe);
});

test('SmtpException::isClientError follows the deciding reply (500-504, 555)', function (): void {
    if (!\class_exists(Reply::class)) {
        skip('Reply is not implemented yet (src/Protocol.php)');
    }
    foreach ([500 => true, 501 => true, 504 => true, 555 => true, 550 => false, 554 => false, 421 => false] as $code => $client) {
        $e = new SmtpException('x', Reason::Rejected, $code < 500 ? Outcome::Transient : Outcome::Permanent,
            Stage::Rcpt, Scope::Recipient, reply: new Reply($code, ['text']));
        Assert::same($client, $e->isClientError(), (string) $code);
    }
});

test('SmtpException survives serialize() and keeps its data and enum cases', function (): void {
    $e = new SmtpException('421 closing', Reason::ConnectionLost, Outcome::Transient, Stage::Rcpt, Scope::Session,
        command: 'RCPT TO:<b@example.org>', retrySafe: true, details: ['errno' => 10054], transcript: ['S: 421 bye'],
        previous: new \RuntimeException('socket'));
    $copy = \unserialize(\serialize($e));
    Assert::instanceOf(SmtpException::class, $copy);
    Assert::same('421 closing', $copy->getMessage());
    Assert::same(Reason::ConnectionLost, $copy->reason);
    Assert::same(Outcome::Transient, $copy->outcome);
    Assert::same(Stage::Rcpt, $copy->stage);
    Assert::same(Scope::Session, $copy->scope);
    Assert::same('RCPT TO:<b@example.org>', $copy->command);
    Assert::true($copy->retrySafe);
    Assert::same(['errno' => 10054], $copy->details);
    Assert::same(['S: 421 bye'], $copy->transcript);
    Assert::same('socket', $copy->getPrevious()->getMessage());
    Assert::true($copy->isTransient());
});

test('MessageException names the field and whether it was an injection attempt', function (): void {
    $e = new MessageException('bad', 'to[1]');
    Assert::same('to[1]', $e->field);
    Assert::false($e->injection);
    $e = new MessageException('bad', 'header.name', true, new \RuntimeException('cause'));
    Assert::true($e->injection);
    Assert::same('cause', $e->getPrevious()->getMessage());
    $copy = \unserialize(\serialize($e));
    Assert::same('header.name', $copy->field);
    Assert::true($copy->injection);
});

test('ConfigException names a missing extension, and UsageException is a plain LogicException', function (): void {
    Assert::same(null, (new ConfigException('bad port'))->extension);
    $e = new ConfigException('ed25519 needs ext-sodium', 'sodium');
    Assert::same('sodium', $e->extension);
    Assert::same('sodium', \unserialize(\serialize($e))->extension);
    $usage = new UsageException('cloning a Mailer is not supported');
    Assert::same('cloning a Mailer is not supported', $usage->getMessage());
    Assert::instanceOf(UsageException::class, \unserialize(\serialize($usage)));
});

test('exception properties are readonly', function (): void {
    $e = new SmtpException('x', Reason::Auth, Outcome::Permanent, Stage::Auth, Scope::Session);
    Assert::throws(\Error::class, function () use ($e): void {
        $e->outcome = Outcome::Transient;
    }, null, 'readonly');
    $m = new MessageException('x', 'subject');
    Assert::throws(\Error::class, function () use ($m): void {
        $m->field = 'to';
    }, null, 'readonly');
});

test('DeliveryUnknownException: scope Transaction, command ".", stage Final or Body only', function () use ($result): void {
    $r = $result();
    $e = new DeliveryUnknownException('timeout after "."', Stage::Final, $r, details: ['phpWarnings' => []], transcript: ['C: .']);
    Assert::same(Scope::Transaction, $e->scope);
    Assert::same(Stage::Final, $e->stage);
    Assert::same('.', $e->command);
    Assert::same($r, $e->result);
    Assert::same(['C: .'], $e->transcript);
    Assert::same(Stage::Body, (new DeliveryUnknownException('terminator write failed', Stage::Body, $r))->stage);
    Assert::throws(\LogicException::class, fn () => new DeliveryUnknownException('x', Stage::Rcpt, $r));
    try {
        throw $e;
    } catch (SmtpException $wrong) {
        Assert::fail('catch (SmtpException) caught a DeliveryUnknownException');
    } catch (DeliveryUnknownException $right) {
        Assert::same($e, $right);
    }
});
