package io.paymos.jmeter.components;

import io.paymos.jmeter.core.PaymosConstants;
import java.awt.BorderLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextField;
import org.apache.jmeter.assertions.gui.AbstractAssertionGui;
import org.apache.jmeter.testelement.TestElement;

/**
 * Swing GUI editor for {@link PaymosWebhookSignatureAssertion}.
 */
public final class PaymosWebhookSignatureAssertionGui extends AbstractAssertionGui {

    private static final long serialVersionUID = 1L;

    /** Menu display label shown in Apache JMeter's Assertions menu. */
    public static final String STATIC_LABEL = "Paymos - Webhook Signature Assertion";

    /** Text field for the primary webhook signing secret or {@code ${...}} expression. */
    private final JTextField webhookSecretField = new JTextField(36);
    /** Text field for an optional secondary rotation secret. */
    private final JTextField secondarySecretField = new JTextField(36);
    /** Text field for the replay tolerance window in seconds. */
    private final JTextField toleranceSecondsField = new JTextField(
            Long.toString(PaymosConstants.DEFAULT_WEBHOOK_TOLERANCE_SECONDS), 16);
    /** Text field for an optional JMeter variable holding {@code X-Webhook-Signature}. */
    private final JTextField signatureVarField = new JTextField(28);
    /** Text field for an optional JMeter variable holding the raw UTF-8 webhook payload. */
    private final JTextField payloadVarField = new JTextField(28);

    /** Creates the GUI panel for {@link PaymosWebhookSignatureAssertion}. */
    public PaymosWebhookSignatureAssertionGui() {
        initLayout();
    }

    @Override
    public String getStaticLabel() {
        return STATIC_LABEL;
    }

    @Override
    public String getLabelResource() {
        return getClass().getSimpleName();
    }

    @Override
    public TestElement createTestElement() {
        PaymosWebhookSignatureAssertion element = new PaymosWebhookSignatureAssertion();
        modifyTestElement(element);
        return element;
    }

    @Override
    public void configure(TestElement element) {
        super.configure(element);
        if (element instanceof PaymosWebhookSignatureAssertion assertion) {
            webhookSecretField.setText(assertion.getWebhookSecret());
            secondarySecretField.setText(assertion.getSecondaryWebhookSecret());
            toleranceSecondsField.setText(assertion.getToleranceSeconds());
            signatureVarField.setText(assertion.getSignatureVariable());
            payloadVarField.setText(assertion.getPayloadVariable());
        }
    }

    @Override
    public void modifyTestElement(TestElement element) {
        super.configureTestElement(element);
        if (element instanceof PaymosWebhookSignatureAssertion assertion) {
            assertion.setWebhookSecret(webhookSecretField.getText());
            assertion.setSecondaryWebhookSecret(secondarySecretField.getText());
            assertion.setToleranceSeconds(toleranceSecondsField.getText());
            assertion.setSignatureVariable(signatureVarField.getText());
            assertion.setPayloadVariable(payloadVarField.getText());
        }
    }

    @Override
    public void clearGui() {
        super.clearGui();
        webhookSecretField.setText("");
        secondarySecretField.setText("");
        toleranceSecondsField.setText(Long.toString(PaymosConstants.DEFAULT_WEBHOOK_TOLERANCE_SECONDS));
        signatureVarField.setText("");
        payloadVarField.setText("");
    }

    private void initLayout() {
        setLayout(new BorderLayout(0, 8));
        setBorder(makeBorder());
        add(makeTitlePanel(), BorderLayout.NORTH);

        JPanel form = new JPanel(new GridBagLayout());
        form.setBorder(BorderFactory.createTitledBorder(
                "Paymos " + PaymosConstants.WEBHOOK_SIGNATURE_HEADER + " Verification"));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 6, 4, 6);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;

        webhookSecretField.setToolTipText("Primary webhook signing secret (use ${PAYMOS_WEBHOOK_SECRET})");
        secondarySecretField.setToolTipText("Optional secondary secret for zero-downtime secret rotation");
        toleranceSecondsField.setToolTipText("Maximum allowed clock skew / replay window in seconds (default 300)");
        signatureVarField.setToolTipText("Optional JMeter variable name holding X-Webhook-Signature (blank = response header)");
        payloadVarField.setToolTipText("Optional JMeter variable name holding raw UTF-8 body (blank = response bytes)");

        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.weightx = 0.0;
        form.add(new JLabel("Webhook Secret (e.g. ${PAYMOS_WEBHOOK_SECRET}):"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        form.add(webhookSecretField, gbc);

        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.weightx = 0.0;
        form.add(new JLabel("Secondary Secret (optional rotation):"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        form.add(secondarySecretField, gbc);

        gbc.gridx = 0;
        gbc.gridy = 2;
        gbc.weightx = 0.0;
        form.add(new JLabel("Replay Tolerance (seconds):"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        form.add(toleranceSecondsField, gbc);

        gbc.gridx = 0;
        gbc.gridy = 3;
        gbc.weightx = 0.0;
        form.add(new JLabel("Signature Variable (optional; blank = HTTP header):"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        form.add(signatureVarField, gbc);

        gbc.gridx = 0;
        gbc.gridy = 4;
        gbc.weightx = 0.0;
        form.add(new JLabel("Payload Variable (optional; blank = HTTP body):"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        form.add(payloadVarField, gbc);

        JPanel wrapper = new JPanel(new BorderLayout());
        wrapper.add(form, BorderLayout.NORTH);
        add(wrapper, BorderLayout.CENTER);
    }
}
