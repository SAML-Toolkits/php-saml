<?php

/**
 * Unit tests for the classes of the bundled xmlseclibs (XMLSecurityKey,
 * XMLSecurityDSig and XMLSecEnc) used directly: the checks that xmlseclibs
 * 3.1.6, 3.2.0 and 3.2.1 added, how the URI of a Reference and of a
 * RetrievalMethod is resolved, the limit of EncryptedKey references and how
 * the elements of a Signature and of an EncryptedData are looked up.
 */
class OneLogin_Saml2_XMLSecLibsBundleTest extends PHPUnit_Framework_TestCase
{
    const XPATH_TRANSFORM = 'http://www.w3.org/TR/1999/REC-xpath-19991116';

    const ENCRYPTED_KEY_TYPE = 'http://www.w3.org/2001/04/xmlenc#EncryptedKey';

    private $_settings;

    /**
    * Initializes the Test Suite
    */
    public function setUp()
    {
        include TEST_ROOT .'/settings/settings1.php';

        $this->_settings = new OneLogin_Saml2_Settings($settingsInfo);
    }

    /**
     * GHSA-m5mw-mr39-66vp, GHSA-w5f2-cpgp-pg76 and GHSA-mwcm-wf7h-hmgq: a HMAC
     * key is a shared secret that is not empty. Certificates and asymmetric
     * keys are not loaded as one.
     *
     * @covers XMLSecurityKey::loadKey
     * @covers XMLSecurityKey::signData
     * @covers XMLSecurityKey::verifySignature
     */
    public function testHmacKeyIsASharedSecret()
    {
        $data = 'data to sign';

        $key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
        $key->loadKey('secret');
        $signature = $key->signData($data);
        $this->assertSame(hash_hmac('sha1', $data, 'secret', true), $signature);
        $this->assertTrue($key->verifySignature($data, $signature));
        $this->assertFalse($key->verifySignature($data.'.', $signature));
        $this->assertFalse($key->verifySignature($data, substr($signature, 0, 19)));
        $this->assertFalse($key->verifySignature($data, null));

        // No key, or an empty one
        $emptySecretSignature = hash_hmac('sha1', $data, '', true);
        foreach (array('not loaded' => null, 'empty string' => '', 'false' => false) as $name => $empty) {
            $key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
            if ($empty !== null) {
                $key->loadKey($empty);
            }
            $this->assertFalse($key->verifySignature($data, $emptySecretSignature), $name);
            $this->assertHmacKeyRejected($key, 'signData', array($data), $name);
        }

        // Certificates and keys, in the formats that OpenSSL reads
        $cert = $this->_settings->getSPcert();
        $certBase64 = str_replace(array('-----BEGIN CERTIFICATE-----', '-----END CERTIFICATE-----', "\r", "\n", ' '), '', $cert);
        $publicKey = openssl_pkey_get_details(openssl_pkey_get_public($cert));
        $materials = array(
            'certificate (PEM)' => $cert,
            'certificate (DER)' => base64_decode($certBase64),
            'certificate (base64)' => $certBase64,
            'public key (PEM)' => $publicKey['key'],
            'private key (PEM)' => $this->_settings->getSPkey(),
        );
        foreach ($materials as $name => $material) {
            $key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
            $this->assertHmacKeyRejected($key, 'loadKey', array($material), $name);
            $this->assertNull($key->key, $name);

            // Also when it is set without loadKey()
            $key->key = $material;
            $this->assertFalse($key->verifySignature($data, hash_hmac('sha1', $data, $material, true)), $name);
            $this->assertHmacKeyRejected($key, 'signData', array($data), $name);
        }

        $key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
        $this->assertHmacKeyRejected($key, 'loadKey', array($cert, false, true), 'loaded as a certificate');
        $this->assertHmacKeyRejected($key, 'loadKey', array('secret', false, true), 'secret loaded as a certificate');
    }

    /**
     * The key that verifies a Signature has the algorithm of its
     * SignatureMethod, and the SignedInfo has one SignatureMethod.
     *
     * @covers XMLSecurityDSig::locateKey
     * @covers XMLSecurityDSig::verify
     */
    public function testSignatureIsVerifiedWithAKeyOfItsSignatureMethod()
    {
        $xml = $this->getSignedXml();
        $cert = $this->_settings->getSPcert();

        $dsig = $this->locateSignature($xml);
        $key = $dsig->locateKey();
        $this->assertSame(XMLSecurityKey::RSA_SHA256, $key->type);
        $this->assertTrue($dsig->validateReference());
        $key->loadKey($cert, false, true);
        $this->assertSame(1, $dsig->verify($key));

        $rsaSha1Key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA1, array('type' => 'public'));
        $rsaSha1Key->loadKey($cert, false, true);
        $hmacKey = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
        $hmacKey->loadKey('secret');
        foreach (array($rsaSha1Key, $hmacKey) as $otherKey) {
            try {
                $dsig->verify($otherKey);
                $this->fail('Exception was not raised');
            } catch (Exception $e) {
                $this->assertEquals('SignatureMethod does not match the verification key algorithm', $e->getMessage());
            }
        }

        // More than one SignatureMethod, or none
        $signatureMethod = '<ds:SignatureMethod Algorithm="'.XMLSecurityKey::RSA_SHA256.'"/>';
        $this->assertContains($signatureMethod, $xml);
        $replacements = array(
            $signatureMethod.'<ds:SignatureMethod Algorithm="'.XMLSecurityKey::HMAC_SHA1.'"/>',
            '<ds:SignatureMethod Algorithm="'.XMLSecurityKey::HMAC_SHA1.'"/>'.$signatureMethod,
            '',
        );
        foreach ($replacements as $replacement) {
            $dsig = $this->locateSignature(str_replace($signatureMethod, $replacement, $xml));
            $this->assertNull($dsig->locateKey());
            try {
                $dsig->verify($key);
                $this->fail('Exception was not raised');
            } catch (Exception $e) {
                $this->assertEquals('Invalid SignatureMethod declaration', $e->getMessage());
            }
        }
    }

    /**
     * GHSA-7h47-29x2-r2gc: the data of a block cipher is the IV and complete
     * blocks, and the padding length is between 1 and the block size.
     *
     * @covers XMLSecurityKey::decryptData
     */
    public function testBlockCipherDataIsChecked()
    {
        $ciphers = array(
            XMLSecurityKey::AES128_CBC => 16,
            XMLSecurityKey::AES192_CBC => 16,
            XMLSecurityKey::AES256_CBC => 16,
            XMLSecurityKey::TRIPLEDES_CBC => 8,
        );

        foreach ($ciphers as $cipher => $blockSize) {
            $key = new XMLSecurityKey($cipher);
            $key->generateSessionKey();

            $plaintexts = array('', 'a', str_repeat('b', $blockSize - 1), str_repeat('c', $blockSize), str_repeat('d', 3 * $blockSize + 5));
            foreach ($plaintexts as $plaintext) {
                $this->assertSame($plaintext, $key->decryptData($key->encryptData($plaintext)), $cipher);
            }

            // IV and one block: the plaintext and one byte of padding, whose value is changed through the IV
            $encrypted = $key->encryptData(str_repeat('e', $blockSize - 1));
            $this->assertSame(2 * $blockSize, strlen($encrypted), $cipher);
            foreach (array(0, $blockSize + 1, 128, 255) as $padding) {
                $this->assertDecryptionFails($key, $this->setPaddingLength($encrypted, $blockSize, $padding), $cipher.' padding '.$padding);
            }
            $this->assertSame('', $key->decryptData($this->setPaddingLength($encrypted, $blockSize, $blockSize)), $cipher);
            $this->assertSame(str_repeat('e', $blockSize - 2), $key->decryptData($this->setPaddingLength($encrypted, $blockSize, 2)), $cipher);

            $incomplete = array(
                'empty' => '',
                'part of the IV' => substr($encrypted, 0, $blockSize - 1),
                'only the IV' => substr($encrypted, 0, $blockSize),
                'part of a block' => substr($encrypted, 0, $blockSize + 3),
                'a block and part of another' => $encrypted.'x',
            );
            foreach ($incomplete as $name => $data) {
                $this->assertDecryptionFails($key, $data, $cipher.' '.$name);
            }
        }
    }

    /**
     * GHSA-7mf5-fjj8-mvjc: XPath Transforms are processed by default, as
     * before, and XMLSecurityDSig::$allowXPathTransforms disables them when
     * a Signature is validated.
     *
     * @covers XMLSecurityDSig::processRefNode
     * @covers XMLSecurityDSig::validateReference
     */
    public function testXPathTransformsCanBeDisabled()
    {
        $transforms = array(
            array(self::XPATH_TRANSFORM => array('query' => 'not(self::comment())')),
            XMLSecurityDSig::EXC_C14N,
        );
        $xml = $this->getSignedXml('item-1', $transforms);
        $this->assertContains('<ds:Transform Algorithm="'.self::XPATH_TRANSFORM.'"><ds:XPath>not(self::comment())</ds:XPath></ds:Transform>', $xml);

        $dsig = $this->locateSignature($xml);
        $this->assertTrue($dsig->allowXPathTransforms);
        $this->assertTrue($dsig->validateReference());
        $this->assertSame(array('item-1'), array_keys($dsig->getValidatedNodes()));

        $dsig = $this->locateSignature($xml);
        $dsig->allowXPathTransforms = false;
        try {
            $dsig->validateReference();
            $this->fail('Exception was not raised');
        } catch (Exception $e) {
            $this->assertEquals('XPath transforms are disabled during reference validation.', $e->getMessage());
        }
        $this->assertNull($dsig->getValidatedNodes());

        // The other Transforms are not affected
        $dsig = $this->locateSignature($this->getSignedXml());
        $dsig->allowXPathTransforms = false;
        $this->assertTrue($dsig->validateReference());

        // Neither is signing
        $dsig = new XMLSecurityDSig();
        $dsig->allowXPathTransforms = false;
        $dom = new DOMDocument();
        $dom->loadXML('<Root><Item ID="item-1">content</Item></Root>');
        $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
        $dsig->addReference($dom->documentElement->firstChild, XMLSecurityDSig::SHA256, $transforms, array('id_name' => 'ID', 'overwrite' => false));
        $this->assertContains(self::XPATH_TRANSFORM, $dsig->sigNode->ownerDocument->saveXML());
    }

    /**
     * The URI of a Reference identifies the only element whose Id (or idKeys
     * attribute) has exactly that value, whatever characters it has.
     * GHSA-9wcx-p7hr-f935: no element is identified in a document that keeps
     * entity references.
     *
     * @covers XMLSecurityDSig::processRefNode
     * @covers XMLSecurityDSig::validateReference
     */
    public function testReferenceIdentifiesOneElementByItsId()
    {
        $ids = array('item-1', '_8e8dc5f69a98cc4c1ff3427e5ce34606fd672f91e6', 'with space', 'with\'apostrophe', 'with"quote', 'with"both\'', '"', "''", 'a=b or c', '1');
        foreach ($ids as $id) {
            // The other identifiers are in the document too
            $xml = $this->getSignedXml($id, null, $ids);
            $dsig = $this->locateSignature($xml);
            $this->assertSame(array($id), $dsig->getRefIDs(), $id);
            $this->assertTrue($dsig->validateReference(), $id);
            $validatedNodes = $dsig->getValidatedNodes();
            $this->assertCount(1, $validatedNodes, $id);
            $validatedNode = reset($validatedNodes);
            $this->assertSame($id, $validatedNode->getAttribute('ID'), $id);
            $this->assertSame('content of '.$id, $validatedNode->textContent, $id);

            $key = $dsig->locateKey();
            $key->loadKey($this->_settings->getSPcert(), false, true);
            $this->assertSame(1, $dsig->verify($key), $id);
        }

        $xml = $this->getSignedXml('item-1');
        $notIdentified = array(
            'no element has the identifier' => str_replace('URI="#item-1"', 'URI="#item-2"', $xml),
            'two elements have the identifier (ID)' => str_replace('</Root>', '<Other ID="item-1"/></Root>', $xml),
            'two elements have the identifier (Id)' => str_replace('</Root>', '<Other Id="item-1"/></Root>', $xml),
            'entity reference' => '<!DOCTYPE Root [<!ENTITY e "entity">]>'.str_replace('</Root>', '<Other>&e;</Other></Root>', $xml),
        );
        foreach ($notIdentified as $name => $modifiedXml) {
            $dsig = $this->locateSignature($modifiedXml, false);
            try {
                $dsig->validateReference();
                $this->fail('Exception was not raised: '.$name);
            } catch (Exception $e) {
                $this->assertEquals('Reference validation failed', $e->getMessage(), $name);
            }
            $this->assertNull($dsig->getValidatedNodes(), $name);
        }
    }

    /**
     * The validated nodes are only available when every Reference of the
     * Signature is validated.
     *
     * @covers XMLSecurityDSig::validateReference
     * @covers XMLSecurityDSig::getValidatedNodes
     */
    public function testValidatedNodesRequireEveryReference()
    {
        $dom = new DOMDocument();
        $dom->loadXML('<Root><Item ID="item-1">first</Item><Item ID="item-2">second</Item></Root>');
        $items = $dom->getElementsByTagName('Item');

        $dsig = new XMLSecurityDSig();
        $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
        $dsig->addReferenceList(array($items->item(0), $items->item(1)), XMLSecurityDSig::SHA256, array(XMLSecurityDSig::EXC_C14N), array('id_name' => 'ID', 'overwrite' => false));
        $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
        $key->loadKey($this->_settings->getSPkey());
        $dsig->sign($key);
        $dsig->appendSignature($dom->documentElement);
        $xml = $dom->saveXML();

        $dsig = $this->locateSignature($xml);
        $this->assertNull($dsig->getValidatedNodes());
        $this->assertTrue($dsig->validateReference());
        $this->assertSame(array('item-1', 'item-2'), array_keys($dsig->getValidatedNodes()));

        $modified = array(
            'second element modified' => str_replace('>second<', '>modified<', $xml),
            'digest algorithm of the second Reference not supported' => preg_replace('#(item-2.*?)'.preg_quote(XMLSecurityDSig::SHA256, '#').'#s', '$1urn:unknown', $xml),
        );
        foreach ($modified as $name => $modifiedXml) {
            $this->assertNotEquals($xml, $modifiedXml, $name);
            $dsig = $this->locateSignature($modifiedXml);
            try {
                $dsig->validateReference();
                $this->fail('Exception was not raised: '.$name);
            } catch (Exception $e) {
                $this->assertNull($dsig->getValidatedNodes(), $name);
            }
        }

        // A second validation starts from scratch
        $dsig = $this->locateSignature($xml);
        $this->assertTrue($dsig->validateReference());
        $this->assertCount(2, $dsig->getValidatedNodes());
        $dsig->sigNode->ownerDocument->getElementsByTagName('Item')->item(1)->nodeValue = 'modified';
        try {
            $dsig->validateReference();
            $this->fail('Exception was not raised');
        } catch (Exception $e) {
            $this->assertEquals('Reference validation failed', $e->getMessage());
        }
        $this->assertNull($dsig->getValidatedNodes());
    }

    /**
     * GHSA-7hf8-fh6v-wmm6: the decrypted data that replaces an EncryptedData
     * must be XML, and it is parsed without loading external entities.
     *
     * @covers XMLSecEnc::decryptNode
     */
    public function testDecryptedDataThatReplacesTheNodeIsParsed()
    {
        $key = new XMLSecurityKey(XMLSecurityKey::AES128_CBC);
        $key->generateSessionKey();

        $external = tempnam(sys_get_temp_dir(), 'xmlseclibs');
        file_put_contents($external, 'content of the external file');

        $useInternalErrors = libxml_use_internal_errors(true);
        $entityLoader = libxml_disable_entity_loader(false);

        $element = $this->decryptAndReplace($key, '<Secret attr="1">text</Secret>', XMLSecEnc::Element);
        $this->assertInstanceOf('DOMElement', $element);
        $this->assertSame('<Root><Secret attr="1">text</Secret></Root>', $element->ownerDocument->saveXML($element->ownerDocument->documentElement));

        $parent = $this->decryptAndReplace($key, 'text<A/><B>b</B>', XMLSecEnc::Content);
        $this->assertSame('<Root>text<A/><B>b</B></Root>', $parent->ownerDocument->saveXML($parent));

        $parent = $this->decryptAndReplace($key, '', XMLSecEnc::Content);
        $this->assertSame('<Root/>', $parent->ownerDocument->saveXML($parent));

        $notXml = array(
            'element: empty' => array('', XMLSecEnc::Element),
            'element: text' => array('text', XMLSecEnc::Element),
            'element: not well formed' => array('<Secret>text', XMLSecEnc::Element),
            'content: not well formed' => array('text<A>', XMLSecEnc::Content),
        );
        foreach ($notXml as $name => $case) {
            try {
                $this->decryptAndReplace($key, $case[0], $case[1]);
                $this->fail('Exception was not raised: '.$name);
            } catch (Exception $e) {
                $this->assertEquals('Failure decrypting Data', $e->getMessage(), $name);
            }
        }

        $withExternalEntity = '<!DOCTYPE Secret [<!ENTITY external SYSTEM "file://'.$external.'">]><Secret>&external;</Secret>';
        try {
            $element = $this->decryptAndReplace($key, $withExternalEntity, XMLSecEnc::Element);
            $result = $element->ownerDocument->saveXML().$element->textContent;
        } catch (Exception $e) {
            $result = $e->getMessage();
        }
        $this->assertNotContains('content of the external file', $result);

        // The settings of libxml are the ones that were set
        $this->assertFalse(libxml_disable_entity_loader($entityLoader));
        libxml_clear_errors();
        libxml_use_internal_errors($useInternalErrors);
        unlink($external);
    }

    /**
     * The URI of a RetrievalMethod identifies the xenc:EncryptedKey whose Id
     * has exactly that value, and the chain of EncryptedKey references that
     * is followed has a limit.
     *
     * @covers XMLSecEnc::staticLocateKeyInfo
     * @covers XMLSecurityKey::fromEncryptedKeyElement
     */
    public function testEncryptedKeyReferences()
    {
        $ids = array('key-1', 'with space', 'with\'apostrophe', 'with"quote', 'with"both\'');
        $encryptedKeys = '';
        foreach ($ids as $position => $id) {
            $encryptedKeys .= $this->buildEncryptedKey($id, base64_encode('key '.$position));
        }
        foreach ($ids as $position => $id) {
            $key = $this->locateKeyInfo($this->buildRetrievalMethod($id), $encryptedKeys);
            $this->assertTrue($key->isEncrypted, $id);
            $this->assertSame(XMLSecurityKey::RSA_OAEP_MGF1P, $key->type, $id);
            $this->assertSame('key '.$position, $key->encryptedCtx->getCipherValue(), $id);
        }

        try {
            $this->locateKeyInfo($this->buildRetrievalMethod('key-2'), $encryptedKeys);
            $this->fail('Exception was not raised');
        } catch (Exception $e) {
            $this->assertEquals("Unable to locate EncryptedKey with @Id='key-2'.", $e->getMessage());
        }

        // Not a reference to an element of the document: the key of the EncryptedData is returned
        foreach (array('', 'key-1', 'http://example.com/#key-1') as $uri) {
            $retrievalMethod = '<ds:RetrievalMethod Type="'.self::ENCRYPTED_KEY_TYPE.'" URI="'.$uri.'"/>';
            $key = $this->locateKeyInfo($retrievalMethod, $encryptedKeys);
            $this->assertFalse($key->isEncrypted, $uri);
            $this->assertSame(XMLSecurityKey::AES128_CBC, $key->type, $uri);
        }

        // An EncryptedKey can reference another one: chains of 10 references are followed
        foreach (array(3 => true, 10 => true, 11 => false, 30 => false) as $length => $followed) {
            $chain = '';
            for ($i = 1; $i < $length; $i++) {
                $chain .= $this->buildEncryptedKey('chain-'.$i, base64_encode('key '.$i), $this->buildRetrievalMethod('chain-'.($i + 1)));
            }
            $chain .= $this->buildEncryptedKey('chain-'.$length, base64_encode('key '.$length));
            $this->assertKeyInfoChain($this->buildRetrievalMethod('chain-1'), $chain, $followed, 'chain of '.$length);
        }

        // An EncryptedKey that references itself, by a RetrievalMethod or inside its own KeyInfo
        $this->assertKeyInfoChain(
            $this->buildRetrievalMethod('loop'),
            $this->buildEncryptedKey('loop', 'AAAA', $this->buildRetrievalMethod('loop')),
            false,
            'reference to itself'
        );
        $this->assertKeyInfoChain(
            $this->buildEncryptedKey('first', 'AAAA', $this->buildRetrievalMethod('second')),
            $this->buildEncryptedKey('second', 'AAAA', $this->buildRetrievalMethod('second')),
            false,
            'embedded EncryptedKey'
        );
    }

    /**
     * As in xmlseclibs 5.0.0, the elements of a Signature and of an
     * EncryptedData are looked up with the prefixes that the library
     * registers, also when the document declares those prefixes, and an
     * EncryptedKey is an element of the XML Encryption namespace.
     *
     * @covers XMLSecurityDSig::validateReference
     * @covers XMLSecurityDSig::verify
     * @covers XMLSecEnc::locateKey
     * @covers XMLSecEnc::staticLocateKeyInfo
     */
    public function testLookupsUseTheNamespacesOfTheLibrary()
    {
        $declarations = '';
        foreach (array('secdsig', 'xmlsecdsig', 'xmlsecenc', 'xmlencr') as $prefix) {
            $declarations .= ' xmlns:'.$prefix.'="urn:other"';
        }

        // A Signature
        $signed = preg_replace('#^<Root#', '<Root'.$declarations, $this->getSignedXml());
        $this->assertContains('xmlns:secdsig="urn:other"', $signed);
        $dsig = $this->locateSignature($signed);
        $key = $dsig->locateKey();
        $this->assertInstanceOf('XMLSecurityKey', $key);
        $this->assertSame(XMLSecurityKey::RSA_SHA256, $key->type);
        $this->assertTrue($dsig->validateReference());
        $key->loadKey($this->_settings->getSPcert(), false, true);
        $this->assertSame(1, $dsig->verify($key));

        // An EncryptedData with its EncryptedKey
        $dom = new DOMDocument();
        $dom->loadXML('<Root><Item>content</Item></Root>');
        $sessionKey = new XMLSecurityKey(XMLSecurityKey::AES128_CBC);
        $sessionKey->generateSessionKey();
        $keyTransport = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, array('type' => 'public'));
        $keyTransport->loadKey($this->_settings->getSPcert(), false, true);
        $enc = new XMLSecEnc();
        $enc->setNode($dom->documentElement->firstChild);
        $enc->type = XMLSecEnc::Element;
        $enc->encryptKey($keyTransport, $sessionKey);
        $enc->encryptNode($sessionKey);
        $encrypted = preg_replace('#^<Root#', '<Root'.$declarations, $dom->saveXML($dom->documentElement));
        $this->assertContains('xmlns:xmlsecenc="urn:other"', $encrypted);

        $dom = new DOMDocument();
        $dom->loadXML($encrypted);
        $enc = new XMLSecEnc();
        $encryptedData = $enc->locateEncryptedData($dom);
        $enc->setNode($encryptedData);
        $enc->type = $encryptedData->getAttribute('Type');
        $dataKey = $enc->locateKey();
        $this->assertInstanceOf('XMLSecurityKey', $dataKey);
        $this->assertSame(XMLSecurityKey::AES128_CBC, $dataKey->type);
        $keyInfo = $enc->locateKeyInfo($dataKey);
        $this->assertTrue($keyInfo->isEncrypted);
        $this->assertSame(XMLSecurityKey::RSA_OAEP_MGF1P, $keyInfo->type);
        $keyInfo->loadKey($this->_settings->getSPkey());
        $dataKey->loadKey($keyInfo->encryptedCtx->decryptKey($keyInfo));
        $this->assertSame('<Item>content</Item>', $enc->decryptNode($dataKey, false));

        // Elements of another namespace are not the EncryptionMethod nor an EncryptedKey
        $dom = new DOMDocument();
        $dom->loadXML(
            '<xenc:EncryptedData xmlns:xenc="'.XMLSecEnc::XMLENCNS.'" xmlns:xmlsecenc="urn:other" Type="'.XMLSecEnc::Element.'">'
            .'<xmlsecenc:EncryptionMethod Algorithm="'.XMLSecurityKey::TRIPLEDES_CBC.'"/>'
            .'<xenc:EncryptionMethod Algorithm="'.XMLSecurityKey::AES256_CBC.'"/>'
            .'<xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData>'
            .'</xenc:EncryptedData>'
        );
        $enc = new XMLSecEnc();
        $enc->setNode($dom->documentElement);
        $this->assertSame(XMLSecurityKey::AES256_CBC, $enc->locateKey()->type);

        $otherKey = '<o:EncryptedKey xmlns:o="urn:other"><xenc:EncryptionMethod Algorithm="'.XMLSecurityKey::RSA_OAEP_MGF1P.'"/>'
            .'<xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></o:EncryptedKey>';
        $key = $this->locateKeyInfo($otherKey, '');
        $this->assertFalse($key->isEncrypted);
        $this->assertSame(XMLSecurityKey::AES128_CBC, $key->type);
    }

    /**
     * Signs the Item element of a document that has the given ID. The
     * Signature is appended to the root element.
     *
     * @param string     $id         ID of the signed element
     * @param array|null $transforms Transforms of the Reference (exc-c14n by default)
     * @param array      $otherIds   IDs of other elements of the document
     *
     * @return string The signed XML
     */
    private function getSignedXml($id = 'item-1', $transforms = null, array $otherIds = array())
    {
        $dom = new DOMDocument();
        $dom->loadXML('<Root/>');
        $signedElement = null;
        foreach (array_unique(array_merge(array($id), $otherIds)) as $itemId) {
            $item = $dom->createElement('Item');
            $item->setAttribute('ID', $itemId);
            $item->appendChild($dom->createTextNode('content of '.$itemId));
            $dom->documentElement->appendChild($item);
            if ($itemId === $id) {
                $signedElement = $item;
            }
        }

        $dsig = new XMLSecurityDSig();
        $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
        $dsig->addReference(
            $signedElement,
            XMLSecurityDSig::SHA256,
            $transforms === null ? array(XMLSecurityDSig::EXC_C14N) : $transforms,
            array('id_name' => 'ID', 'overwrite' => false)
        );
        $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
        $key->loadKey($this->_settings->getSPkey());
        $dsig->sign($key);
        $dsig->appendSignature($dom->documentElement);

        return $dom->saveXML($dom->documentElement);
    }

    /**
     * @param string $xml          Signed XML
     * @param bool   $canonicalize Canonicalize the SignedInfo, as needed to verify the Signature
     *
     * @return XMLSecurityDSig With the Signature of the document located
     */
    private function locateSignature($xml, $canonicalize = true)
    {
        $dom = new DOMDocument();
        $dom->loadXML($xml);

        $dsig = new XMLSecurityDSig();
        $dsig->idKeys = array('ID');
        $this->assertInstanceOf('DOMElement', $dsig->locateSignature($dom));
        if ($canonicalize) {
            $dsig->canonicalizeSignedInfo();
        }
        return $dsig;
    }

    /**
     * @param string $encrypted     IV and one encrypted block whose padding length is 1
     * @param int    $blockSize     Block size of the cipher
     * @param int    $paddingLength New value of the last byte of the plaintext
     *
     * @return string
     */
    private function setPaddingLength($encrypted, $blockSize, $paddingLength)
    {
        $encrypted[$blockSize - 1] = chr(ord($encrypted[$blockSize - 1]) ^ 1 ^ $paddingLength);
        return $encrypted;
    }

    /**
     * @param XMLSecurityKey $key  Block cipher key
     * @param string         $data Encrypted data
     * @param string         $name Name of the case
     */
    private function assertDecryptionFails(XMLSecurityKey $key, $data, $name)
    {
        try {
            $key->decryptData($data);
            $this->fail('Exception was not raised: '.$name);
        } catch (Exception $e) {
            $this->assertEquals('Failure decrypting Data', $e->getMessage(), $name);
        }
    }

    /**
     * @param XMLSecurityKey $key       HMAC key
     * @param string         $method    Method to call
     * @param array          $arguments Its arguments
     * @param string         $name      Name of the case
     */
    private function assertHmacKeyRejected(XMLSecurityKey $key, $method, array $arguments, $name)
    {
        try {
            call_user_func_array(array($key, $method), $arguments);
            $this->fail('Exception was not raised: '.$name);
        } catch (Exception $e) {
            $this->assertEquals('Invalid HMAC key material', $e->getMessage(), $name);
        }
    }

    /**
     * Encrypts the data and decrypts the EncryptedData of a document,
     * replacing it with the decrypted data.
     *
     * @param XMLSecurityKey $key       Block cipher key
     * @param string         $plaintext Data to encrypt
     * @param string         $type      Type of the EncryptedData
     *
     * @return DOMNode
     */
    private function decryptAndReplace(XMLSecurityKey $key, $plaintext, $type)
    {
        $dom = new DOMDocument();
        $dom->loadXML(
            '<Root><xenc:EncryptedData xmlns:xenc="'.XMLSecEnc::XMLENCNS.'" Type="'.$type.'">'
            .'<xenc:CipherData><xenc:CipherValue>'.base64_encode($key->encryptData($plaintext)).'</xenc:CipherValue></xenc:CipherData>'
            .'</xenc:EncryptedData></Root>'
        );

        $enc = new XMLSecEnc();
        $encryptedData = $enc->locateEncryptedData($dom);
        $enc->setNode($encryptedData);
        $enc->type = $encryptedData->getAttribute('Type');
        return $enc->decryptNode($key, true);
    }

    /**
     * @param string $id ID of the referenced xenc:EncryptedKey
     *
     * @return string ds:RetrievalMethod
     */
    private function buildRetrievalMethod($id)
    {
        return '<ds:RetrievalMethod Type="'.self::ENCRYPTED_KEY_TYPE.'" URI="#'.htmlspecialchars($id, ENT_QUOTES).'"/>';
    }

    /**
     * @param string $id             Id of the xenc:EncryptedKey
     * @param string $cipherValue    Its CipherValue
     * @param string $keyInfoContent Content of its ds:KeyInfo
     *
     * @return string xenc:EncryptedKey
     */
    private function buildEncryptedKey($id, $cipherValue, $keyInfoContent = '')
    {
        return '<xenc:EncryptedKey Id="'.htmlspecialchars($id, ENT_QUOTES).'">'
            .'<xenc:EncryptionMethod Algorithm="'.XMLSecurityKey::RSA_OAEP_MGF1P.'"/>'
            .($keyInfoContent === '' ? '' : '<ds:KeyInfo>'.$keyInfoContent.'</ds:KeyInfo>')
            .'<xenc:CipherData><xenc:CipherValue>'.$cipherValue.'</xenc:CipherValue></xenc:CipherData>'
            .'</xenc:EncryptedKey>';
    }

    /**
     * Locates the key of an EncryptedData with the given KeyInfo.
     *
     * @param string $keyInfoContent Content of the ds:KeyInfo of the EncryptedData
     * @param string $encryptedKeys  xenc:EncryptedKey elements of the document
     *
     * @return XMLSecurityKey
     */
    private function locateKeyInfo($keyInfoContent, $encryptedKeys)
    {
        $dom = new DOMDocument();
        $dom->loadXML(
            '<Root xmlns:xenc="'.XMLSecEnc::XMLENCNS.'" xmlns:ds="'.XMLSecurityDSig::XMLDSIGNS.'">'
            .'<xenc:EncryptedData Type="'.XMLSecEnc::Element.'">'
            .'<xenc:EncryptionMethod Algorithm="'.XMLSecurityKey::AES128_CBC.'"/>'
            .'<ds:KeyInfo>'.$keyInfoContent.'</ds:KeyInfo>'
            .'<xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData>'
            .'</xenc:EncryptedData>'
            .'<Keys>'.$encryptedKeys.'</Keys>'
            .'</Root>'
        );

        $enc = new XMLSecEnc();
        $enc->setNode($enc->locateEncryptedData($dom));
        return $enc->locateKeyInfo($enc->locateKey());
    }

    /**
     * @param string $keyInfoContent Content of the ds:KeyInfo of the EncryptedData
     * @param string $encryptedKeys  xenc:EncryptedKey elements of the document
     * @param bool   $followed       If the chain of references is followed
     * @param string $name           Name of the case
     */
    private function assertKeyInfoChain($keyInfoContent, $encryptedKeys, $followed, $name)
    {
        try {
            $key = $this->locateKeyInfo($keyInfoContent, $encryptedKeys);
            $this->assertTrue($followed, $name);
            $this->assertTrue($key->isEncrypted, $name);
        } catch (PHPUnit_Framework_AssertionFailedError $e) {
            throw $e;
        } catch (Exception $e) {
            $this->assertFalse($followed, $name);
            $this->assertEquals('EncryptedKey reference chain is too deep', $e->getMessage(), $name);
        }
    }
}
