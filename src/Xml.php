<?php
declare(strict_types=1);

namespace S3Store;

final class Xml
{
    public const NS = 'http://s3.amazonaws.com/doc/2006-03-01/';

    public static function e(string|int|float|null $v): string
    {
        // Strip characters XML 1.0 cannot carry, then escape.
        $s = preg_replace('/[^\x{9}\x{A}\x{D}\x{20}-\x{D7FF}\x{E000}-\x{FFFD}\x{10000}-\x{10FFFF}]/u', '', (string) $v) ?? '';
        return htmlspecialchars($s, ENT_XML1 | ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    public static function el(string $name, string|int|float|null $value): string
    {
        return "<$name>" . self::e($value) . "</$name>";
    }

    public static function doc(string $root, string $inner): string
    {
        return '<?xml version="1.0" encoding="UTF-8"?>' . "\n"
            . '<' . $root . ' xmlns="' . self::NS . '">' . $inner . '</' . $root . '>';
    }

    public static function parse(string $body): \DOMElement
    {
        if (trim($body) === '') {
            throw new S3Error('MalformedXML', 'The request body is empty.');
        }
        if (stripos($body, '<!DOCTYPE') !== false || stripos($body, '<!ENTITY') !== false) {
            throw new S3Error('MalformedXML', 'Document type declarations are not allowed.');
        }
        $doc = new \DOMDocument();
        $prev = libxml_use_internal_errors(true);
        $ok = $doc->loadXML($body, LIBXML_NONET);
        libxml_clear_errors();
        libxml_use_internal_errors($prev);
        if (!$ok || !$doc->documentElement) {
            throw new S3Error('MalformedXML', 'The XML you provided was not well-formed.');
        }
        return $doc->documentElement;
    }

    /** @return \DOMElement[] direct children with this local name, any namespace */
    public static function children(\DOMElement $el, string $local): array
    {
        $out = [];
        foreach ($el->childNodes as $c) {
            if ($c instanceof \DOMElement && $c->localName === $local) {
                $out[] = $c;
            }
        }
        return $out;
    }

    public static function text(\DOMElement $el, string $local): ?string
    {
        $c = self::children($el, $local);
        return $c ? $c[0]->textContent : null;
    }

    public static function isoTime(int|float|string $ts): string
    {
        return gmdate('Y-m-d\TH:i:s', (int) $ts) . '.000Z';
    }

    public static function httpTime(int|float|string $ts): string
    {
        return gmdate('D, d M Y H:i:s', (int) $ts) . ' GMT';
    }
}
