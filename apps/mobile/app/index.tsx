import { toHex } from '@cerebryte-mobile/core';
import { StyleSheet, Text, View } from 'react-native';

export default function Index() {
  return (
    <View style={styles.screen}>
      <Text>This app is not set up yet.</Text>
      {/* Shows that the shared core is bundled and runs. */}
      <Text>Core check: {toHex(Uint8Array.of(0xc0, 0xde))}</Text>
    </View>
  );
}

const styles = StyleSheet.create({
  screen: { flex: 1, alignItems: 'center', justifyContent: 'center', gap: 8 },
});
