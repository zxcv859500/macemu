package udif

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
)

const maxPlistDepth = 64

func parsePlist(data []byte) (any, error) {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, fmt.Errorf("read property list: %w", err)
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "plist" {
			continue
		}
		for {
			token, err = decoder.Token()
			if err != nil {
				return nil, fmt.Errorf("read property list root: %w", err)
			}
			if child, ok := token.(xml.StartElement); ok {
				return parsePlistValue(decoder, child, 0)
			}
		}
	}
}

func parsePlistValue(decoder *xml.Decoder, start xml.StartElement, depth int) (any, error) {
	if depth > maxPlistDepth {
		return nil, fmt.Errorf("property list nesting exceeds %d", maxPlistDepth)
	}
	switch start.Name.Local {
	case "dict":
		out := make(map[string]any)
		for {
			token, err := decoder.Token()
			if err != nil {
				return nil, fmt.Errorf("read property list dictionary: %w", err)
			}
			switch token := token.(type) {
			case xml.EndElement:
				if token.Name == start.Name {
					return out, nil
				}
			case xml.StartElement:
				if token.Name.Local != "key" {
					return nil, fmt.Errorf("property list dictionary expected key, got %q", token.Name.Local)
				}
				key, err := plistText(decoder, token)
				if err != nil {
					return nil, err
				}
				if _, exists := out[key]; exists {
					return nil, fmt.Errorf("property list has duplicate key %q", key)
				}
				valueStart, err := nextPlistStart(decoder)
				if err != nil {
					return nil, err
				}
				value, err := parsePlistValue(decoder, valueStart, depth+1)
				if err != nil {
					return nil, err
				}
				out[key] = value
			}
		}
	case "array":
		out := make([]any, 0)
		for {
			token, err := decoder.Token()
			if err != nil {
				return nil, fmt.Errorf("read property list array: %w", err)
			}
			switch token := token.(type) {
			case xml.EndElement:
				if token.Name == start.Name {
					return out, nil
				}
			case xml.StartElement:
				value, err := parsePlistValue(decoder, token, depth+1)
				if err != nil {
					return nil, err
				}
				out = append(out, value)
			}
		}
	case "string", "key":
		return plistText(decoder, start)
	case "data":
		encoded, err := plistText(decoder, start)
		if err != nil {
			return nil, err
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(encoded), ""))
		if err != nil {
			return nil, fmt.Errorf("decode property list data: %w", err)
		}
		return decoded, nil
	case "integer":
		value, err := plistText(decoder, start)
		if err != nil {
			return nil, err
		}
		parsed, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse property list integer: %w", err)
		}
		return parsed, nil
	case "true", "false":
		if err := decoder.Skip(); err != nil {
			return nil, err
		}
		return start.Name.Local == "true", nil
	default:
		return nil, fmt.Errorf("unsupported property list element %q", start.Name.Local)
	}
}

func nextPlistStart(decoder *xml.Decoder) (xml.StartElement, error) {
	for {
		token, err := decoder.Token()
		if err != nil {
			return xml.StartElement{}, fmt.Errorf("read property list value: %w", err)
		}
		if start, ok := token.(xml.StartElement); ok {
			return start, nil
		}
		if end, ok := token.(xml.EndElement); ok {
			return xml.StartElement{}, fmt.Errorf("property list ended at %q before its value", end.Name.Local)
		}
	}
}

func plistText(decoder *xml.Decoder, start xml.StartElement) (string, error) {
	var value string
	if err := decoder.DecodeElement(&value, &start); err != nil {
		return "", fmt.Errorf("read property list %s: %w", start.Name.Local, err)
	}
	return value, nil
}
