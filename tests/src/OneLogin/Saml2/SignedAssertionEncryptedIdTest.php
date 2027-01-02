<?php

namespace OneLogin\Saml2\Tests;

use OneLogin\Saml2\Constants;
use OneLogin\Saml2\Response;
use OneLogin\Saml2\Settings;
use OneLogin\Saml2\ValidationError;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;
use DOMDocument;

/**
 * A signed Assertion with an EncryptedID in its Subject, delivered in an EncryptedAssertion (#627)
 */
class SignedAssertionEncryptedIdTest extends \PHPUnit\Framework\TestCase
{
    use EncryptedNameIdTrait;

    const NAME_ID = 'ONELOGIN_9c86c4542ab9d6fce07f2f7fd335287b9b3cdf69';

    /**
     * Signs the Assertion with the key of customPath/certs/metadata, which acts as the IdP
     *
     * @param string $assertion saml:Assertion element
     *
     * @return DOMDocument
     */
    private function signAssertion($assertion)
    {
        $doc = new DOMDocument();
        $doc->loadXML($assertion);

        $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
        $key->loadKey(TEST_ROOT . '/data/customPath/certs/metadata.key', true);

        $dsig = new XMLSecurityDSig();
        $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
        $dsig->addReferenceList(
            array($doc->documentElement),
            XMLSecurityDSig::SHA256,
            array('http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N),
            array('id_name' => 'ID', 'overwrite' => false)
        );
        $dsig->sign($key);
        $dsig->add509Cert(file_get_contents(TEST_ROOT . '/data/customPath/certs/metadata.crt'));

        // The Signature goes right after the Issuer
        $issuer = $doc->documentElement->getElementsByTagNameNS(Constants::NS_SAML, 'Issuer')->item(0);
        $dsig->insertSignature($doc->documentElement, $issuer->nextSibling);

        return $doc;
    }

    /**
     * @param bool|string $encryptedId   Put the NameID in an EncryptedID, or the saml:EncryptedID element to use
     * @param string      $dataAlgorithm Data encryption algorithm of the EncryptedID
     *
     * @return string Base64 encoded Response
     */
    private function buildResponse($encryptedId, $dataAlgorithm = XMLSecurityKey::AES128_GCM)
    {
        $nameId = '<saml:NameID xmlns:saml="' . Constants::NS_SAML . '">' . self::NAME_ID . '</saml:NameID>';
        if (is_string($encryptedId)) {
            $nameId = $encryptedId;
        } elseif ($encryptedId) {
            $nameId = '<saml:EncryptedID xmlns:saml="' . Constants::NS_SAML . '">' . $this->encryptForSP($nameId, XMLSecurityKey::RSA_OAEP_MGF1P, null, false, $dataAlgorithm) . '</saml:EncryptedID>';
        }

        $assertion = '<saml:Assertion xmlns:saml="' . Constants::NS_SAML . '" ID="_cccd6024116641fe48e0ae2c51220d02755f96c98d" Version="2.0" IssueInstant="2014-03-31T18:23:24Z">'
            . '<saml:Issuer>http://idp.example.com/</saml:Issuer>'
            . '<saml:Subject>' . $nameId . '</saml:Subject>'
            . '</saml:Assertion>';
        $signed = $this->signAssertion($assertion);

        return base64_encode(
            '<samlp:Response xmlns:samlp="' . Constants::NS_SAMLP . '" xmlns:saml="' . Constants::NS_SAML . '" ID="_cccd6024116641fe48e0ae2c51220d02755f96c98e" Version="2.0" IssueInstant="2014-03-31T18:23:24Z">'
            . '<saml:Issuer>http://idp.example.com/</saml:Issuer>'
            . '<samlp:Status><samlp:StatusCode Value="' . Constants::STATUS_SUCCESS . '"/></samlp:Status>'
            . '<saml:EncryptedAssertion>' . $this->encryptForSP($signed->documentElement) . '</saml:EncryptedAssertion>'
            . '</samlp:Response>'
        );
    }

    /**
     * @return Settings
     */
    private function getSettings(array $security = array())
    {
        include TEST_ROOT . '/settings/settings1.php';
        $settingsInfo['security'] = $security + $settingsInfo['security'];
        $settingsInfo['idp']['x509cert'] = file_get_contents(TEST_ROOT . '/data/customPath/certs/metadata.crt');

        return new Settings($settingsInfo);
    }

    /**
     * Control: the same signed and encrypted Assertion with a plain NameID is valid
     *
     * @covers OneLogin\Saml2\Response::isValid
     */
    public function testSignedEncryptedAssertionWithNameId()
    {
        $response = new Response($this->getSettings(), $this->buildResponse(false));

        $this->assertTrue($response->isValid(), (string) $response->getError());
        $this->assertSame(self::NAME_ID, $response->getNameId());
    }

    /**
     * The EncryptedID must be decrypted after the signature of the Assertion is validated, or the
     * signed content is changed and the signature is not valid anymore
     *
     * @covers OneLogin\Saml2\Response::isValid
     * @covers OneLogin\Saml2\Response::getNameId
     */
    public function testSignedEncryptedAssertionWithEncryptedId()
    {
        $response = new Response($this->getSettings(), $this->buildResponse(true));

        $this->assertTrue($response->isValid(), (string) $response->getError());
        $this->assertSame(self::NAME_ID, $response->getNameId());
    }

    /**
     * Once the signature of the Assertion is validated, isValid decrypts the EncryptedID, so an
     * encryption algorithm that is not allowed is reported by isValid
     *
     * @covers OneLogin\Saml2\Response::isValid
     */
    public function testSignedEncryptedAssertionWithEncryptedIdAlgorithmNotAllowed()
    {
        $xml = $this->buildResponse(true, XMLSecurityKey::AES128_CBC);

        $response = new Response($this->getSettings(), $xml);
        $this->assertTrue($response->isValid(), (string) $response->getError());
        $this->assertSame(self::NAME_ID, $response->getNameId());

        $response = new Response($this->getSettings(array('allowCBCEncryption' => false)), $xml);
        $this->assertFalse($response->isValid());
        $this->assertSame(ValidationError::ENCRYPTION_ALGORITHM_NOT_ALLOWED, $response->getErrorException()->getCode());
    }

    /**
     * An EncryptedID that can not be decrypted does not make the Assertion unavailable: isValid reports it
     * once the signature of the Assertion is validated, and getNameId each time it is called
     *
     * @covers OneLogin\Saml2\Response::isValid
     * @covers OneLogin\Saml2\Response::getNameId
     */
    public function testSignedEncryptedAssertionWithEncryptedIdNotDecryptable()
    {
        $encryptedId = $this->buildEncryptedNameId(XMLSecurityKey::RSA_OAEP_MGF1P, random_bytes(32));

        $response = new Response($this->getSettings(), $this->buildResponse($encryptedId));
        $this->assertTrue($response->encrypted);
        $this->assertFalse($response->isValid());
        $this->assertSame(ValidationError::DECRYPTION_FAILED, $response->getErrorException()->getCode());
        $this->assertSame('Failure decrypting Data', $response->getError());

        for ($i = 0; $i < 2; $i++) {
            try {
                $response->getNameId();
                $this->fail('Exception was not raised');
            } catch (ValidationError $e) {
                $this->assertSame(ValidationError::DECRYPTION_FAILED, $e->getCode());
            }
        }
    }
}
