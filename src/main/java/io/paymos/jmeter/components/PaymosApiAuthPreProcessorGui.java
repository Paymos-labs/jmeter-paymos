package io.paymos.jmeter.components;

import io.paymos.jmeter.core.PaymosConstants;
import java.awt.BorderLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import javax.swing.BorderFactory;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextField;
import org.apache.jmeter.processor.gui.AbstractPreProcessorGui;
import org.apache.jmeter.testelement.TestElement;

/**
 * Swing GUI editor for {@link PaymosApiAuthPreProcessor}.
 */
public final class PaymosApiAuthPreProcessorGui extends AbstractPreProcessorGui {

    private static final long serialVersionUID = 1L;

    /** Menu display label shown in Apache JMeter's Pre Processors menu. */
    public static final String STATIC_LABEL = "Paymos - API Auth PreProcessor";

    /** Text field for the Merchant API key or {@code ${...}} expression. */
    private final JTextField apiKeyField = new JTextField(36);
    /** Text field for the Merchant API signing secret or {@code ${...}} expression. */
    private final JTextField apiSecretField = new JTextField(36);
    /** Checkbox controlling RFC 3986 query sorting prior to signing. */
    private final JCheckBox canonicalizeQueryCheck = new JCheckBox(
            "Canonicalize and RFC 3986 sort query parameters before signing", true);
    /** Checkbox enabling non-{@code api.paymos.io} target hosts for local mock servers. */
    private final JCheckBox allowCustomHostCheck = new JCheckBox(
            "Allow custom host (unsafe: opt-in for local mock servers only; default locks to https://"
                    + PaymosConstants.API_HOST + ")",
            false);

    /** Creates the GUI panel for {@link PaymosApiAuthPreProcessor}. */
    public PaymosApiAuthPreProcessorGui() {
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
        PaymosApiAuthPreProcessor element = new PaymosApiAuthPreProcessor();
        modifyTestElement(element);
        return element;
    }

    @Override
    public void configure(TestElement element) {
        super.configure(element);
        if (element instanceof PaymosApiAuthPreProcessor processor) {
            apiKeyField.setText(processor.getApiKey());
            apiSecretField.setText(processor.getApiSecret());
            canonicalizeQueryCheck.setSelected(processor.isCanonicalizeQuery());
            allowCustomHostCheck.setSelected(processor.isAllowCustomHost());
        }
    }

    @Override
    public void modifyTestElement(TestElement element) {
        super.configureTestElement(element);
        if (element instanceof PaymosApiAuthPreProcessor processor) {
            processor.setApiKey(apiKeyField.getText());
            processor.setApiSecret(apiSecretField.getText());
            processor.setCanonicalizeQuery(canonicalizeQueryCheck.isSelected());
            processor.setAllowCustomHost(allowCustomHostCheck.isSelected());
        }
    }

    @Override
    public void clearGui() {
        super.clearGui();
        apiKeyField.setText("");
        apiSecretField.setText("");
        canonicalizeQueryCheck.setSelected(true);
        allowCustomHostCheck.setSelected(false);
    }

    private void initLayout() {
        setLayout(new BorderLayout(0, 8));
        setBorder(makeBorder());
        add(makeTitlePanel(), BorderLayout.NORTH);

        JPanel form = new JPanel(new GridBagLayout());
        form.setBorder(BorderFactory.createTitledBorder("Paymos Merchant API v1 HMAC-SHA256 Signing"));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 6, 4, 6);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;

        apiKeyField.setToolTipText("Merchant API key (pk_live_*, pk_test_*, rk_live_*, rk_test_*) or ${PAYMOS_API_KEY}");
        apiSecretField.setToolTipText("Merchant API signing secret — use ${PAYMOS_API_SECRET} instead of hardcoding");

        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.weightx = 0.0;
        form.add(new JLabel("API Key (e.g. ${PAYMOS_API_KEY}):"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        form.add(apiKeyField, gbc);

        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.weightx = 0.0;
        form.add(new JLabel("API Secret (e.g. ${PAYMOS_API_SECRET}):"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        form.add(apiSecretField, gbc);

        gbc.gridx = 0;
        gbc.gridy = 2;
        gbc.gridwidth = 2;
        form.add(canonicalizeQueryCheck, gbc);

        gbc.gridy = 3;
        form.add(allowCustomHostCheck, gbc);

        gbc.gridy = 4;
        form.add(
                new JLabel("Single canonical API host: " + PaymosConstants.API_BASE_URL
                        + " (Production and Sandbox selected by API key prefix)."),
                gbc
        );

        JPanel wrapper = new JPanel(new BorderLayout());
        wrapper.add(form, BorderLayout.NORTH);
        add(wrapper, BorderLayout.CENTER);
    }
}
