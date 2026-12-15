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
import org.apache.jmeter.processor.gui.AbstractPreProcessorGui;
import org.apache.jmeter.testelement.TestElement;

/**
 * Swing GUI editor for {@link PaymosWebhookSignPreProcessor}.
 */
public final class PaymosWebhookSignPreProcessorGui extends AbstractPreProcessorGui {

    private static final long serialVersionUID = 1L;

    /** Menu display label shown in Apache JMeter's Pre Processors menu. */
    public static final String STATIC_LABEL = "Paymos - Webhook Sign PreProcessor";

    /** Text field for the primary webhook signing secret or {@code ${...}} expression. */
    private final JTextField webhookSecretField = new JTextField(36);
    /** Text field for an optional secondary secret used to emit dual-{@code v1=} rotation headers. */
    private final JTextField secondarySecretField = new JTextField(36);
    /** Text field for the signed timestamp offset in seconds. */
    private final JTextField timestampOffsetField = new JTextField("0", 16);

    /** Creates the GUI panel for {@link PaymosWebhookSignPreProcessor}. */
    public PaymosWebhookSignPreProcessorGui() {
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
        PaymosWebhookSignPreProcessor element = new PaymosWebhookSignPreProcessor();
        modifyTestElement(element);
        return element;
    }

    @Override
    public void configure(TestElement element) {
        super.configure(element);
        if (element instanceof PaymosWebhookSignPreProcessor processor) {
            webhookSecretField.setText(processor.getWebhookSecret());
            secondarySecretField.setText(processor.getSecondaryWebhookSecret());
            timestampOffsetField.setText(processor.getTimestampOffsetSeconds());
        }
    }

    @Override
    public void modifyTestElement(TestElement element) {
        super.configureTestElement(element);
        if (element instanceof PaymosWebhookSignPreProcessor processor) {
            processor.setWebhookSecret(webhookSecretField.getText());
            processor.setSecondaryWebhookSecret(secondarySecretField.getText());
            processor.setTimestampOffsetSeconds(timestampOffsetField.getText());
        }
    }

    @Override
    public void clearGui() {
        super.clearGui();
        webhookSecretField.setText("");
        secondarySecretField.setText("");
        timestampOffsetField.setText("0");
    }

    private void initLayout() {
        setLayout(new BorderLayout(0, 8));
        setBorder(makeBorder());
        add(makeTitlePanel(), BorderLayout.NORTH);

        JPanel form = new JPanel(new GridBagLayout());
        form.setBorder(BorderFactory.createTitledBorder(
                "Paymos " + PaymosConstants.WEBHOOK_SIGNATURE_HEADER + " Request Signing"));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 6, 4, 6);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;

        webhookSecretField.setToolTipText("Primary webhook signing secret (use ${PAYMOS_WEBHOOK_SECRET})");
        secondarySecretField.setToolTipText("Optional second secret to emit dual v1= rotation signatures");
        timestampOffsetField.setToolTipText("Signed offset in seconds from current UTC time (e.g. -600 for replay test)");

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
        form.add(new JLabel("Secondary Secret (optional rotation v1=):"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        form.add(secondarySecretField, gbc);

        gbc.gridx = 0;
        gbc.gridy = 2;
        gbc.weightx = 0.0;
        form.add(new JLabel("Timestamp Offset (seconds):"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        form.add(timestampOffsetField, gbc);

        gbc.gridx = 0;
        gbc.gridy = 3;
        gbc.gridwidth = 2;
        form.add(
                new JLabel("Signs exact UTF-8 request body as " + PaymosConstants.WEBHOOK_SIGNATURE_HEADER
                        + ": t={unix},v1={64-lower-hex}[,v1=...]"),
                gbc
        );

        JPanel wrapper = new JPanel(new BorderLayout());
        wrapper.add(form, BorderLayout.NORTH);
        add(wrapper, BorderLayout.CENTER);
    }
}
